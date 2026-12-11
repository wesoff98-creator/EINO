package sec

import (
	"os"
	"strings"
	"testing"
)

// A note is not a finding, and a reader skimming a report has to see which words
// a model wrote. The mark is in the report line and in the log line.
func TestAModelNoteIsMarkedAsOne(t *testing.T) {
	eng, _ := canaryEngagement(t, true)
	if _, err := eng.RecordNoteFrom("127.0.0.1", "http", "the login form looks custom", "the model", NoteOriginModel); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RecordNote("127.0.0.1", "http", "I saw this myself", "Ahmed"); err != nil {
		t.Fatal(err)
	}
	notes, err := Notes(eng.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var model, human bool
	for _, n := range notes {
		switch n.Origin {
		case NoteOriginModel:
			model = true
		case NoteOriginHuman:
			human = true
		}
	}
	if !model || !human {
		t.Fatalf("origins not recorded: model %v human %v (%+v)", model, human, notes)
	}
	raw, err := os.ReadFile(AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"origin":"model"`) {
		t.Fatal("the log line does not record the note's origin")
	}
	// And the report prints the mark next to the note.
	recs, _ := ReadRecords(AuditPathFor(eng.Dir))
	report := RenderReport(BuildReport(eng.Guard, nil, recs, ReportOptions{}))
	if !strings.Contains(report, "model note") {
		t.Fatal("the report does not mark the model's note")
	}
	if !strings.Contains(report, "human note") {
		t.Fatal("the report does not mark the human note")
	}
	// The HTML door prints the same list with the same mark; a door that
	// dropped notes would let the page claim there are none.
	page := RenderReportHTML(BuildReport(eng.Guard, nil, recs, ReportOptions{}))
	if !strings.Contains(page, "model note") || !strings.Contains(page, "human note") {
		t.Fatal("the HTML report does not mark the notes")
	}
}
