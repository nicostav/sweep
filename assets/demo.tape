# Demo tape for the README preview: one interactive run, from the setup form
# through the live scan to the findings summary. Render from the repo root:
#
#     make && vhs assets/demo.tape
#
# The target is a deliberately weak local TLS server; assets/demo-setup.sh
# starts it inside a throwaway namespace so nothing of the recording host
# (interfaces, addresses) shows up and no third-party host is scanned.
Output assets/demo.gif
Set Theme "Dracula"
Set Width 1000
Set Height 560
Set FontSize 14
Set TypingSpeed 30ms
Set Framerate 24
Set PlaybackSpeed 1

Hide
Type "exec unshare -rnm sh assets/demo-setup.sh"
Enter
Sleep 2s
Type "clear"
Enter
Show

Type "sweep --customer acme --domain app.example.com --stages syn,deep,ssl --root /tmp/demo"
Enter
Sleep 1.5s

# Page 1 (general): accept the prefilled values.
Enter
Enter
Enter
Enter
Sleep 1s

# Page 2 (scan settings): linger on the stages, then accept.
Sleep 1.5s
Enter
Enter
Enter
Enter
Sleep 1s

# Address confirmation, then the scan runs and prints its summary.
Enter
Wait+Screen@120s /Run directory/
Sleep 4s
