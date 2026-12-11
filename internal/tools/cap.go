package tools

import (
	"fmt"
	"strings"
)

// DefaultOutputCap is how many bytes of a command's output go back to the
// model. A failing suite or a verbose log can be hundreds of kilobytes, and
// every byte is re-sent on every later round trip of the turn, so an uncapped
// result is paid for many times over.
const DefaultOutputCap = 12000

// CapOutput keeps a tool result inside a byte budget by cutting the middle.
// The head is where a command says what it is doing and the tail is where a
// test run says what failed, so both survive; the cut is stated in one line so
// the model knows it is not looking at everything and can narrow its command.
func CapOutput(s string, budget int) (string, bool) {
	if budget <= 0 {
		budget = DefaultOutputCap
	}
	if len(s) <= budget {
		return s, false
	}
	// Room for the marker itself, so the result never exceeds the budget.
	keep := budget - 160
	if keep < 200 {
		keep = 200
	}
	headLen := keep * 6 / 10
	tailLen := keep - headLen
	// Cut on line boundaries: half a line reads as corruption to a model.
	if i := strings.LastIndexByte(s[:headLen], '\n'); i > 0 {
		headLen = i + 1
	}
	tailStart := len(s) - tailLen
	if j := strings.IndexByte(s[tailStart:], '\n'); j >= 0 && tailStart+j+1 < len(s) {
		tailStart += j + 1
	}
	if tailStart <= headLen {
		return s[:budget], true
	}
	cut := s[headLen:tailStart]
	marker := fmt.Sprintf("\n… [%d bytes and %d lines cut from the middle; run a narrower command or read the file to see them] …\n",
		len(cut), strings.Count(cut, "\n"))
	return s[:headLen] + marker + s[tailStart:], true
}

// streamBuf collects a command's output while it runs. It keeps the head and a
// rolling tail and drops the middle, because the head says what the command is
// doing and the tail is where a failure is reported. A head-only buffer looks
// fine until a long log ends with the one line that matters, and then that line
// is gone.
type streamBuf struct {
	headMax int
	tailMax int
	head    []byte
	tail    []byte
	dropped int
}

func newStreamBuf(headMax, tailMax int) *streamBuf {
	return &streamBuf{headMax: headMax, tailMax: tailMax}
}

func (s *streamBuf) Write(p []byte) {
	if len(s.head) < s.headMax {
		n := s.headMax - len(s.head)
		if n > len(p) {
			n = len(p)
		}
		s.head = append(s.head, p[:n]...)
		p = p[n:]
	}
	if len(p) == 0 {
		return
	}
	s.tail = append(s.tail, p...)
	if len(s.tail) > s.tailMax {
		over := len(s.tail) - s.tailMax
		s.dropped += over
		s.tail = append(s.tail[:0], s.tail[over:]...)
	}
}

// String joins the two halves, stating the cut when there was one.
func (s *streamBuf) String() string {
	if s.dropped == 0 && len(s.tail) == 0 {
		return string(s.head)
	}
	if s.dropped == 0 {
		return string(s.head) + string(s.tail)
	}
	return string(s.head) +
		fmt.Sprintf("\n… [%d bytes cut from the middle of the command output] …\n", s.dropped) +
		string(s.tail)
}
