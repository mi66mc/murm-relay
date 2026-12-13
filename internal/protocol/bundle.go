package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

const BundleMediaType = "application/x-murm-bundle+ndjson"

var (
	ErrBundleLineTooLong = errors.New("bundle line exceeds max_line_bytes")
	ErrBundleTooLarge    = errors.New("bundle exceeds max_total_bytes")
	ErrBundleTooMany     = errors.New("bundle exceeds max_lines")
)

// BundleOptions bounds streaming .murm NDJSON bundle import (MIP-06).
type BundleOptions struct {
	MaxLineBytes  int
	MaxTotalBytes int64
	MaxLines      int
	MaxJSONDepth  int
}

// BundleLineError records a per-line verification failure without aborting valid lines.
type BundleLineError struct {
	Line int
	Err  error
}

// BundleResult summarizes a streaming .murm import pass.
type BundleResult struct {
	Valid      int
	Duplicates int
	Errors     []BundleLineError
}

// WriteBundleEvent writes one canonical signed event as a single LF-terminated NDJSON line.
func WriteBundleEvent(w io.Writer, ev *Event) error {
	if _, err := w.Write(ev.Canonical); err != nil {
		return err
	}
	_, err := w.Write([]byte{'\n'})
	return err
}

// ReadBundle streams a .murm NDJSON bundle line by line with strict bounds,
// tolerating both LF and CRLF, deduplicating by verified event ID, and
// isolating corrupted lines.
func ReadBundle(r io.Reader, opts BundleOptions, onEvent func(*Event) error) (BundleResult, error) {
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = 1048576
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = 64 * 1024 * 1024
	}
	if opts.MaxLines <= 0 {
		opts.MaxLines = 100000
	}
	if opts.MaxJSONDepth <= 0 {
		opts.MaxJSONDepth = 32
	}

	br := bufio.NewReaderSize(r, 32*1024)
	seen := make(map[string]struct{})
	var res BundleResult
	var totalBytes int64
	lineNum := 0

	for {
		line, eof, err := readBoundedLine(br, opts.MaxLineBytes)
		if err != nil {
			if errors.Is(err, ErrBundleLineTooLong) {
				return res, fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			return res, err
		}
		if len(line) == 0 && eof {
			break
		}
		lineNum++
		if lineNum > opts.MaxLines {
			return res, ErrBundleTooMany
		}
		totalBytes += int64(len(line))
		if totalBytes > opts.MaxTotalBytes {
			return res, ErrBundleTooLarge
		}

		// Strip trailing \n and optional \r (CRLF tolerance per MIP-06).
		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimSpace(line)) == 0 {
			if eof {
				break
			}
			continue
		}

		ev, verr := ParseAndVerifyEvent(line, opts.MaxJSONDepth)
		if verr != nil {
			res.Errors = append(res.Errors, BundleLineError{Line: lineNum, Err: verr})
		} else {
			if _, dup := seen[ev.ID]; dup {
				res.Duplicates++
			} else {
				seen[ev.ID] = struct{}{}
				if err := onEvent(ev); err != nil {
					return res, err
				}
				res.Valid++
			}
		}

		if eof {
			break
		}
	}

	return res, nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > maxBytes+2 { // allow trailing \r\n
			return nil, false, ErrBundleLineTooLong
		}
		out = append(out, frag...)
		if err == nil {
			return out, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return out, true, nil
		}
		return nil, false, err
	}
}
