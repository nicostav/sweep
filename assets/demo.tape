# Demo tape for the README preview: sweep's interactive flow against
# testssl.sh. Render from the repo root with:  vhs assets/demo.tape
Output assets/demo.gif
Set Theme "Dracula"
Set Width 1000
Set Height 560
Set FontSize 14
Set TypingSpeed 30ms
Set Framerate 24
Set PlaybackSpeed 1

Type "cd bin"
Enter
Sleep 0.5s
Type "./sweep --help"
Enter
Sleep 1.2s

Type "clear"
Enter
Sleep 0.4s

# Start the interactive flow, prefilled for the testssl.sh target; the
# engagement root points at a scratch dir so the demo is self-contained.
Type "./sweep --customer testssl --domain testssl.sh --root /tmp/sweep-demo"
Enter
Sleep 1.5s

# Root warning: pick "Continue without root" (second option).
Down
Sleep 0.3s
Enter
Sleep 1.2s

# Page 1 (general): customer, domain(s), port, network label -> page 2.
Enter
Sleep 0.25s
Enter
Sleep 0.25s
Enter
Sleep 0.25s
Enter
Sleep 0.8s

# Page 2 (scan settings): interface, stages (defaults), min/max rate.
Enter
Sleep 0.4s
Enter
Sleep 0.4s
Enter
Sleep 0.25s
Enter
Sleep 1.5s

# DNS resolves testssl.sh; answer the IPv6 confirm (default: no).
Enter
Sleep 2.5s

# Preflight + scan start; abort cleanly with Ctrl+C.
Ctrl+C
Sleep 1s
