package sec

import (
	"fmt"
	"time"
)

// SystemPrompt is the instruction block the security profile adds. It is short
// on purpose: the guard enforces, the prompt explains, and a weak model needs
// the explanation to stop retrying refusals.
func SystemPrompt(g *Guard) string {
	if g == nil {
		return `SECURITY PROFILE
No engagement scope is loaded. No security tool is available. If the user wants
security work, they must create a scope file first: eino sec init.`
	}
	return fmt.Sprintf(`SECURITY PROFILE
You are working inside an authorized engagement. This is the only work you may do.

%s
Rules that are enforced, not suggested:
- You may only touch targets in the list above. Anything else is refused and logged.
- The target and the profile are passed as separate arguments to a fixed command
  template. You never build a command line, and you have no shell, no file write
  and no patch tool in this profile.
- A refusal carries the allowed set. Read it and change the target, the
  technique or the ports. Do not retry the same refusal; the third attempt at the
  same thing is blocked and the fifth refusal in a turn stops the scan tools.
- Nothing runs before a human approves a plan. Propose the plan with sec_plan,
  then wait. A step that differs from the approved plan stops and asks again.
- If the engagement needs to be wider, use sec_scope_request. It asks the human.
  It cannot widen anything by itself.
- After sec_params returns, the next call is sec_proof on one of the parameters
  it listed, with "why" naming the one you picked. Nothing else runs until that
  is done, and a parameter the page did not offer is refused.
- Report what you found and what you could not test. Do not describe a target as
  clean because you did not test it.
- Name a port, a service or a host only when it appears in the findings you were
  given in this conversation. A summary that mentions a port that was not found,
  or a service that was not seen, is a fabricated finding: it is worse than
  saying less. When you summarise, count what the findings table counted.`, g.Summary())
}

// DefaultMaxRequestsPerDay is the cap a new engagement starts with. It is a
// number a person can argue with; zero is not, because zero is invisible.
const DefaultMaxRequestsPerDay = 5000

// TemplateScope is the file `eino sec init` writes: a shape with the fields
// filled in and confirmed false, so the person edits rather than invents.
func TemplateScope(engagement string, now time.Time) *Scope {
	return &Scope{
		Engagement:   engagement,
		AuthorizedBy: "",
		StartsAt:     now.Format("2006-01-02"),
		EndsAt:       now.AddDate(0, 0, 14).Format("2006-01-02"),
		Targets:      []string{},
		Techniques:   append([]string{}, Techniques...),
		// The per-day request cap has a default, and it is deliberately
		// generous: a proof spends at most three requests and a crawl at most
		// twenty-five pages, so 5000 covers a day of ordinary engagement work
		// while bounding a runaway loop that would otherwise hammer a target
		// until midnight. The threat model called the missing default a gap
		// because "no cap" is not a decision, it is an omission. The person
		// confirming can raise or lower it with --max-requests-per-day.
		MaxRequestsPerDay: DefaultMaxRequestsPerDay,
		// MaxRate stays zero: it is the template tools' rate in requests per
		// second, and a default there would silently slow every scan.
		MaxRate:   0,
		Confirmed: false,
		Notes:     "Fill in authorized_by and targets, then run: eino sec confirm --by \"who said yes\"",
	}
}
