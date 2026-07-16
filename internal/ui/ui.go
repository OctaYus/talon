// Package ui provides ANSI-colored terminal logging for talon. Colors are
// auto-disabled when stderr isn't a TTY or when NO_COLOR is set.
package ui

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// Enabled reports whether ANSI colors should be emitted.
var Enabled = detectColor()

// Disable forces colors off (e.g. from a --no-color flag).
func Disable() { Enabled = false }

func detectColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0 // a TTY is a character device
}

const (
	reset   = "\x1b[0m"
	cBold   = "1"
	cDim    = "2"
	cRed    = "31"
	cGreen  = "32"
	cYellow = "33"
	cBlue   = "34"
	cMag    = "35"
	cCyan   = "36"
	cGray   = "90"
)

func paint(code, s string) string {
	if !Enabled {
		return s
	}
	return "\x1b[" + code + "m" + s + reset
}

// Color helpers.
func Bold(s string) string   { return paint(cBold, s) }
func Dim(s string) string    { return paint(cDim, s) }
func Red(s string) string    { return paint(cRed, s) }
func Green(s string) string  { return paint(cGreen, s) }
func Yellow(s string) string { return paint(cYellow, s) }
func Blue(s string) string   { return paint(cBlue, s) }
func Cyan(s string) string   { return paint(cCyan, s) }
func Gray(s string) string   { return paint(cGray, s) }

// Severity colorizes a severity label.
func Severity(sev string) string {
	switch sev {
	case "high":
		return paint(cRed, "high")
	case "medium":
		return paint(cYellow, "medium")
	case "low":
		return paint(cCyan, "low")
	default:
		return paint(cGray, sev)
	}
}

// Logger is a concurrency-safe, prefixed, colored stderr logger.
type Logger struct {
	mu      sync.Mutex
	w       io.Writer
	verbose bool
}

// NewLogger writes to stderr; verbose enables the granular per-fetch stream.
func NewLogger(verbose bool) *Logger {
	return &Logger{w: os.Stderr, verbose: verbose}
}

func (l *Logger) write(prefix, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, prefix+" "+format+"\n", args...)
}

// Info logs a neutral status line.  [*]
func (l *Logger) Info(format string, args ...any) {
	l.write(paint(cCyan, "[*]"), format, args...)
}

// Good logs a positive/found event.  [+]
func (l *Logger) Good(format string, args ...any) {
	l.write(paint(cGreen, "[+]"), format, args...)
}

// Warn logs a warning.  [!]
func (l *Logger) Warn(format string, args ...any) {
	l.write(paint(cYellow, "[!]"), format, args...)
}

// Error logs an error.  [-]
func (l *Logger) Error(format string, args ...any) {
	l.write(paint(cRed, "[-]"), format, args...)
}

// Verbose logs only when verbose mode is on.  [.]
func (l *Logger) Verbose(format string, args ...any) {
	if !l.verbose {
		return
	}
	l.write(paint(cGray, "[.]"), format, args...)
}

// Verbosef is the func-callback form passed to the collector.
func (l *Logger) Verbosef(format string, args ...any) { l.Verbose(format, args...) }

// Banner prints the startup banner.
func (l *Logger) Banner(text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.w, paint(cBold, paint(cMag, text)))
}

// Plain prints a raw line (already colorized) to stderr.
func (l *Logger) Plain(text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.w, text)
}
