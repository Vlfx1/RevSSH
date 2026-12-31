package client

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	maxLogFileBytes  = 5 * 1024 * 1024
	maxLogFileCopies = 3
)

type rotatingFileWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	maxFiles int
	file     *os.File
	size     int64
}

func openRotatingLog(path string) (*rotatingFileWriter, error) {
	if path == "" {
		return nil, fmt.Errorf("empty log path")
	}
	if err := rejectReparsePath(path); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("log path is a symlink: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	w := &rotatingFileWriter{path: path, maxBytes: maxLogFileBytes, maxFiles: maxLogFileCopies}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingFileWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.file = f
	w.size = st.Size()
	return nil
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return err
		}
		w.file = nil
	}
	if w.maxFiles < 2 {
		_ = os.Remove(w.path)
		w.size = 0
		return w.openLocked()
	}
	oldest := fmt.Sprintf("%s.%d", w.path, w.maxFiles-1)
	_ = os.Remove(oldest)
	for i := w.maxFiles - 2; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			if err := os.Rename(src, dst); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(w.path); err == nil {
		_ = os.Remove(fmt.Sprintf("%s.1", w.path))
		if err := os.Rename(w.path, fmt.Sprintf("%s.1", w.path)); err != nil {
			return err
		}
	}
	w.size = 0
	return w.openLocked()
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if int64(len(p)) > w.maxBytes {
		// Keep the file bounded even for an oversized single record.
		trimmed := p[len(p)-int(w.maxBytes):]
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
		if _, err := w.file.Write(trimmed); err != nil {
			return 0, err
		}
		w.size = int64(len(trimmed))
		return len(p), nil
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

var (
	logSinkMu sync.Mutex
	logSink   io.Writer
)

func setLogSink(w io.Writer) func() {
	logSinkMu.Lock()
	prev := logSink
	logSink = w
	logSinkMu.Unlock()
	return func() {
		logSinkMu.Lock()
		logSink = prev
		logSinkMu.Unlock()
	}
}

func writeLogSink(text string) {
	logSinkMu.Lock()
	w := logSink
	logSinkMu.Unlock()
	if w != nil {
		_, _ = io.WriteString(w, text)
	}
}
