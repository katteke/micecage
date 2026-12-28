package main

// Linux only: the broker reads its callers with SO_PEERCRED, keeps its
// process from being dumped or traced by the same account, and locks its
// memory against swap.

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

// noDumps makes this process non-dumpable: no core file, and another
// process of the same account cannot read its memory through ptrace or
// /proc/PID/mem (on top of Yama's ptrace_scope).
func noDumps() error {
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// makeNonDumpable is noDumps, called before any secret is read (a variable
// so a test sees every command that reads one calls it).
var makeNonDumpable = noDumps

func dumpable() int {
	r, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	return int(r)
}

// lockAllMemory keeps every page of the broker, now and later, out of swap:
// the request buffers, the keys, and the copies Go makes that micecage
// cannot wipe (a variable so the tests never lock their own process).
var lockAllMemory = func() error {
	return syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
}

func ioctlTermios(fd int, req uintptr, t *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(t)))
	if errno != 0 {
		return errno
	}
	return nil
}

func isTerminal(f *os.File) bool {
	var t syscall.Termios
	return ioctlTermios(int(f.Fd()), syscall.TCGETS, &t) == nil
}

// readHidden asks on the terminal itself (/dev/tty), with echo off, so a
// passphrase is never on the screen nor in a pipe another program reads.
// Ctrl-C, a hang-up or a kill at the prompt puts echo back before the
// program ends.
func readHidden(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	fd := int(tty.Fd())
	var old syscall.Termios
	if err := ioctlTermios(fd, syscall.TCGETS, &old); err != nil {
		return nil, err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sig)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case s := <-sig:
			ioctlTermios(fd, syscall.TCSETS, &old)
			tty.WriteString("\n")
			code := 1
			if n, ok := s.(syscall.Signal); ok {
				code = 128 + int(n)
			}
			os.Exit(code)
		case <-done:
		}
	}()
	quiet := old
	quiet.Lflag &^= syscall.ECHO
	quiet.Lflag |= syscall.ICANON | syscall.ISIG
	if err := ioctlTermios(fd, syscall.TCSETS, &quiet); err != nil {
		return nil, err
	}
	defer ioctlTermios(fd, syscall.TCSETS, &old)
	tty.WriteString(prompt)
	line, err := readSecret(tty, 1024)
	tty.WriteString("\n")
	return line, err
}

// readSecret reads one line of at most limit bytes into a buffer of its
// own and returns it without the line end; nothing else holds a copy (no
// bufio, no string), so wiping what it returns wipes the secret. It reads
// whole chunks: give it a descriptor that holds only the secret.
func readSecret(f io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, limit+2)
	n := 0
	for {
		if n == len(buf) {
			wipe(buf)
			return nil, errors.New("the line is too long")
		}
		m, err := f.Read(buf[n:])
		for i := n; i < n+m; i++ {
			if buf[i] == '\n' {
				wipe(buf[i:])
				end := i
				if end > 0 && buf[end-1] == '\r' {
					end--
					buf[end] = 0
				}
				return buf[:end], nil
			}
		}
		n += m
		if err != nil {
			if errors.Is(err, io.EOF) && n > 0 {
				return buf[:n], nil
			}
			wipe(buf)
			return nil, err
		}
	}
}
