package main

// The socket's protocol: one JSON request line, one JSON response line. A
// file descriptor (the write end of a pipe, for fill and sudo) travels as
// SCM_RIGHTS with the request's first message, one at most. Who asks is
// never a field: the broker reads it from the kernel (SO_PEERCRED), and a
// request with any field it does not know is refused.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"syscall"
)

const (
	// maxRequest bounds one request line; with the connection caps it
	// bounds the broker's memory (docs/threat-model.md, finding H3).
	maxRequest = 2 << 20
	maxBodyIn  = 1 << 20
	maxValue   = 16 << 10
)

// recordInput is a secret as the owner gives it (put, import).
type recordInput struct {
	Name   string `json:"name"`
	Kind   string `json:"kind,omitempty"`
	User   string `json:"user,omitempty"`
	Value  []byte `json:"value,omitempty"`
	TOTP   []byte `json:"totp,omitempty"`
	Note   string `json:"note,omitempty"`
	Policy policy `json:"policy"`
	Origin string `json:"origin,omitempty"`
}

func (r *recordInput) wipe() {
	wipe(r.Value)
	wipe(r.TOTP)
}

type request struct {
	Op         string `json:"op"`
	Passphrase []byte `json:"passphrase,omitempty"`
	TTL        string `json:"ttl,omitempty"`
	// unlock: take a store or log older than its journal anchor as it is.
	AcceptRollback bool   `json:"accept_rollback,omitempty"`
	Name           string `json:"name,omitempty"`
	Use            string `json:"use,omitempty"`
	// http
	Method string            `json:"method,omitempty"`
	URL    string            `json:"url,omitempty"`
	Header map[string]string `json:"header,omitempty"`
	Body   []byte            `json:"body,omitempty"`
	// fill: user, password or code; fill and sudo: the program the caller
	// says it started (a claim, logged as one).
	Field string   `json:"field,omitempty"`
	Argv  []string `json:"argv,omitempty"`
	// put and import
	Records []recordInput `json:"records,omitempty"`
	Policy  *policy       `json:"policy,omitempty"`
	DryRun  bool          `json:"dry_run,omitempty"`
	Tail    int           `json:"tail,omitempty"`
}

func (r *request) wipe() {
	wipe(r.Passphrase)
	for i := range r.Records {
		r.Records[i].wipe()
	}
}

type errBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type response struct {
	OK    bool     `json:"ok"`
	Error *errBody `json:"error,omitempty"`
	Data  any      `json:"data,omitempty"`
}

// opError is a refusal or failure with lmice's error shape; its code sets
// the command's exit code.
type opError struct{ errBody }

func (e *opError) Error() string { return e.Message }

func fail(code, message, hint string) *opError {
	return &opError{errBody{Code: code, Message: message, Hint: hint}}
}

// readRequest reads one request line and the descriptor sent with its
// first message (-1 when none). A descriptor in a later message is dropped
// by the kernel (the later reads give it no room), more than one in the
// first is refused, and every buffer that held the line is wiped. A line
// past smallRequest is read on only while one of the big slots is free, so
// what all the connections being read hold stays small (finding N2).
func readRequest(c *net.UnixConn, big chan struct{}) (request, int, error) {
	buf := make([]byte, 16*1024)
	defer wipe(buf)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
	fds := parseRights(oob[:oobn])
	if len(fds) > 1 {
		closeFDs(fds)
		return request{}, -1, fail("usage", "a request carries one descriptor at most", "")
	}
	fd := -1
	if len(fds) == 1 {
		fd = fds[0]
	}
	refuse := func(e error) (request, int, error) {
		if fd >= 0 {
			closeFD(fd)
		}
		return request{}, -1, e
	}
	data := make([]byte, 0, 16*1024)
	defer func() { wipe(data[:cap(data)]) }()
	held := false
	defer func() {
		if held {
			<-big
		}
	}()
	for {
		if n > 0 {
			if len(data)+n > smallRequest && !held {
				select {
				case big <- struct{}{}:
					held = true
				default:
					return refuse(fail("busy", fmt.Sprintf("%d long requests are being read: try again in a moment", cap(big)), ""))
				}
			}
			if len(data)+n > cap(data) {
				grown := make([]byte, len(data), min(2*cap(data)+n, maxRequest+len(buf)))
				copy(grown, data)
				wipe(data[:cap(data)])
				data = grown
			}
			data = append(data, buf[:n]...)
		}
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[:i]
			break
		}
		if len(data) > maxRequest {
			return refuse(fail("usage", "the request is larger than 2 MiB", ""))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return refuse(fail("usage", "the request ended without a newline", ""))
			}
			return refuse(err)
		}
		n, err = c.Read(buf)
	}
	r, err := decodeRequest(data)
	if err != nil {
		return refuse(fail("usage", fmt.Sprintf("not a micecage request: %v", err), ""))
	}
	if err := r.checkSizes(); err != nil {
		r.wipe()
		return refuse(fail("usage", err.Error(), ""))
	}
	return r, fd, nil
}

func parseRights(oob []byte) []int {
	var fds []int
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for i := range msgs {
		if rights, err := syscall.ParseUnixRights(&msgs[i]); err == nil {
			fds = append(fds, rights...)
		}
	}
	return fds
}

// decodeRequest decodes a request line and wipes it. json.Decoder keeps
// its own copy of what it reads (with the passphrase in it), so the strict
// check is done by knownFields, whose copies are wiped, and the decoding by
// json.Unmarshal, which reads the line in place.
func decodeRequest(data []byte) (request, error) {
	defer wipe(data)
	var r request
	if err := knownFields(data, reflect.TypeOf(r)); err != nil {
		return request{}, err
	}
	if err := json.Unmarshal(data, &r); err != nil {
		r.wipe()
		return request{}, err
	}
	return r, nil
}

// knownFields refuses an object key its Go type does not have, at every
// level, as json.Decoder's DisallowUnknownFields does (names matched
// without case, as encoding/json matches them).
func knownFields(raw []byte, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		var m map[string]json.RawMessage
		err := json.Unmarshal(raw, &m)
		defer func() {
			for _, v := range m {
				wipe(v)
			}
		}()
		if err != nil {
			return err
		}
		for k, v := range m {
			f, ok := fieldOf(t, k)
			if !ok {
				return fmt.Errorf("json: unknown field %q", capText(k, 64))
			}
			if err := knownFields(v, f.Type); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var items []json.RawMessage
		err := json.Unmarshal(raw, &items)
		defer func() {
			for _, v := range items {
				wipe(v)
			}
		}()
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := knownFields(it, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func fieldOf(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" {
			name = f.Name
		}
		if name != "-" && strings.EqualFold(name, key) {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// checkSizes caps every field a caller sends (finding H3): what the log,
// the store and the scrubber handle stays small.
func (r *request) checkSizes() error {
	short := map[string]string{"op": r.Op, "ttl": r.TTL, "use": r.Use, "method": r.Method, "field": r.Field}
	for k, v := range short {
		if len(v) > 32 {
			return fmt.Errorf("%s is longer than 32 bytes", k)
		}
	}
	switch {
	case len(r.Name) > 160:
		return errors.New("the name is longer than 160 bytes")
	case len(r.Passphrase) > 1024:
		return errors.New("the passphrase is longer than 1024 bytes")
	case len(r.URL) > 8<<10:
		return errors.New("the address is longer than 8 KiB")
	case len(r.Header) > 32:
		return errors.New("more than 32 headers")
	case len(r.Body) > maxBodyIn:
		return errors.New("the body is larger than 1 MiB")
	case len(r.Argv) > 64:
		return errors.New("more than 64 words in argv")
	case len(r.Records) > 1000:
		return errors.New("more than 1000 secrets in one request: import in parts")
	case r.Tail < 0 || r.Tail > 100000:
		return errors.New("tail is 0 to 100000")
	}
	for k, v := range r.Header {
		if len(k) > 64 || len(v) > 8<<10 {
			return errors.New("a header longer than 64 bytes (name) or 8 KiB (value)")
		}
	}
	for _, a := range r.Argv {
		if len(a) > 4096 {
			return errors.New("an argv word longer than 4 KiB")
		}
	}
	for _, in := range r.Records {
		switch {
		case len(in.Name) > 160 || len(in.Kind) > 64 || len(in.User) > 256 || len(in.Origin) > 256:
			return fmt.Errorf("%s: a name, kind, user or origin too long", capText(in.Name, 64))
		case len(in.Value) > maxValue:
			return fmt.Errorf("%s: the value is larger than 16 KiB", capText(in.Name, 64))
		case len(in.TOTP) > 1024 || len(in.Note) > 4096:
			return fmt.Errorf("%s: the seed (1 KiB) or the note (4 KiB) is too long", capText(in.Name, 64))
		}
		if err := in.Policy.checkSizes(); err != nil {
			return err
		}
	}
	if r.Policy != nil {
		return r.Policy.checkSizes()
	}
	return nil
}

func (p policy) checkSizes() error {
	lists := [][]string{p.Callers, p.Uses, p.Fill, p.Sudo}
	if p.HTTP != nil {
		lists = append(lists, p.HTTP.Hosts, p.HTTP.Paths, p.HTTP.Methods, p.HTTP.Headers)
		if len(p.HTTP.Auth) > 80 || len(p.HTTP.ContentType) > 128 {
			return errors.New("auth (80 bytes) or the content type (128) is too long")
		}
	}
	for _, l := range lists {
		if len(l) > 64 {
			return errors.New("a policy list longer than 64 items")
		}
		for _, s := range l {
			if len(s) > 1024 {
				return errors.New("a policy item longer than 1 KiB")
			}
		}
	}
	return nil
}

// closeFD closes a descriptor the broker was given (a variable so a test
// counts closes: finding M1).
var closeFD = syscall.Close

func closeFDs(fds []int) {
	for _, fd := range fds {
		closeFD(fd)
	}
}

func writeResponse(c *net.UnixConn, r response) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = c.Write(append(raw, '\n'))
	return err
}

// encodeRequest is the request line. The passphrase is spliced in from a
// buffer of our own, so json's pooled encoder never holds it.
func encodeRequest(req request) ([]byte, error) {
	pass := req.Passphrase
	req.Passphrase = nil
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return append(raw, '\n'), nil
	}
	const key = `"passphrase":"`
	b64 := base64.StdEncoding.EncodedLen(len(pass))
	out := make([]byte, 0, len(raw)+len(key)+b64+3)
	out = append(out, '{')
	out = append(out, key...)
	start := len(out)
	out = out[:start+b64]
	base64.StdEncoding.Encode(out[start:], pass)
	out = append(out, '"')
	if len(raw) > 2 {
		out = append(out, ',')
	}
	out = append(out, raw[1:]...)
	return append(out, '\n'), nil
}
