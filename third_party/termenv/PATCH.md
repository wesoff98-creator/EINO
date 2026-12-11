# Why this copy of termenv exists

Upstream: github.com/muesli/termenv v0.16.0, unmodified except for one constant.

`OSCTimeout` is a const in termenv, so it cannot be set from outside. It is the
time a terminal has to answer the OSC 11 background-colour query, and Bubble Tea
queries it in its package init, before main() runs - so nothing in our code can
precede it. On a terminal that does not answer, that was five seconds of blank
screen before EINO drew anything, which reads as a broken tool.

The patch sets it to 150ms: long enough for a terminal that answers (the reply
arrives in single-digit milliseconds), short enough that one that does not costs
a blink instead of a stall.

To update: copy the new upstream version over this directory and re-apply the
constant change, then `go build ./...` and check that startup is still fast on a
terminal that does not answer OSC 11.
