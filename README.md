# EINO

A terminal security agent for offensive testing you are authorised to run. One
static binary, no runtime dependencies, built for a phone keyboard as much as a
desktop.

EINO's rule is that nothing happens before a scope is signed. You write the
scope, you sign it with your own name, and from then on a guard refuses every
target outside it. `proof.dos` and `proof.destroy` are refused in code and no
grant opens them. Every request, refusal and finding is written to an
append-only audit chain you can verify afterwards.

## Install

No Go needed. Download the file for your machine from the
[latest release](https://github.com/wesoff98-creator/EINO/releases/latest).

`uname -m` prints `aarch64` on Termux, Raspberry Pi and most phones, `x86_64` on
a normal Linux desktop.

```sh
# aarch64
curl -LO https://github.com/wesoff98-creator/EINO/releases/latest/download/eino-linux-arm64
curl -LO https://github.com/wesoff98-creator/EINO/releases/latest/download/eino-linux-arm64.sha256
sha256sum -c eino-linux-arm64.sha256
chmod +x eino-linux-arm64
./eino-linux-arm64

# x86_64
curl -LO https://github.com/wesoff98-creator/EINO/releases/latest/download/eino-linux-amd64
curl -LO https://github.com/wesoff98-creator/EINO/releases/latest/download/eino-linux-amd64.sha256
sha256sum -c eino-linux-amd64.sha256
chmod +x eino-linux-amd64
./eino-linux-amd64
```

Each release binary is built on the architecture it is for and executed there
before it is uploaded, and the release notes record that run.

## First run

With no arguments, `eino` opens the security console. With no engagement yet it
tells you the three commands that create one:

```sh
eino sec init --engagement "client-name"    # write an unconfirmed scope
eino sec confirm --dir PATH --by "you"      # review it and sign it
eino                                       # the console
```

A scope names the targets, the techniques and the payload classes the signature
opens, and it carries a window. `eino sec show` prints it with the plan and the
audit head at any time.

## What it does

```sh
eino sec crawl --url URL        follow a page's links, record what each one offers
eino sec params --url URL       read a page for the inputs a proof can inject into
eino sec proof --url U --param P --class CLASS   prove one class by effect
eino sec findings               what the engagement has found, with its evidence
eino sec coverage               what was tested, with what numbers, and what was not
eino sec verify                 verify the authorization record and the audit chain
eino sec resume                 where the campaign stands, and the step after the last one
eino sec report                 the report: markdown and json, evidence and audit head
```

A finding is only written when the effect was real. The differential prover
compares payload pairs and checks the page is stable before it claims; the
enumeration prover compares an identity known to exist with two made-up ones;
the redirect prover needs a Location header it can point at. A class that finds
nothing says so, and a class that could not run says why.

Discovery reads what the target publishes: an OpenAPI or Swagger document at the
usual paths gives endpoints, query parameters and body fields, and every row it
produces is marked `spec_discovered` so "the tool knew where to look" is never
read as "the tool found it". A target that publishes nothing gets crawled and
seeded instead.

## Measured, not claimed

`eino sec bench` runs the tool against a target with known planted bugs and a
control set, and reports precision, recall, a false positive rate over rows that
are actually clean, requests and wall time. The current numbers on OWASP Juice
Shop v20.5.0, unauthenticated, with the six seed URLs taken from the
application's own route table:

| arm | detected | missed | never tested | precision | recall | recall* | FPR | requests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| crawl only | 0 | 0 | 5 | n/a | 0.000 | 0.000 | 0.000 (0 of 2) | 18 |
| crawl + 6 seeds | 2 | 1 | 2 | 1.000 (2/2) | 0.667 (2/3) | 0.400 (2/5) | 0.000 (0 of 2) | 173 |

Two of the five planted rows need an authenticated session, which is why the
unauthenticated ceiling is 3 reachable rows and the tool finds 2 of those 3. The
row it misses is an open redirect whose truth row cannot be scored as written:
the application allows a redirect only when the URL contains an allowlisted
string, so a bare offsite URL is refused with 406 by design. The full account,
including the corrections to earlier numbers, is in `docs/secbench.md`.

## Build from source

Go 1.26 or newer:

```sh
git clone https://github.com/wesoff98-creator/EINO.git
cd EINO
go build -trimpath -ldflags="-s -w" -o eino .
./eino sec --help
```

`go install github.com/wesoff98-creator/eino@latest` does not work, and the
reason is structural rather than an oversight: go.mod carries
`replace github.com/muesli/termenv => ./third_party/termenv`, a patched copy with
a 150 ms terminal-query timeout, and Go refuses to install a module that carries
replace directives. The replace cannot simply be dropped, because the theme code
passes a termenv profile into glamour, whose public API is typed against the
upstream module. Use the release binaries or the clone-and-build line above.

## Use

Only on systems you are authorised to test. The scope you sign is the record of
that authorisation, and the tool will not act outside it.
