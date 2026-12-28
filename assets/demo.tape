# Demo tape for the README preview: the interactive setup form, then the
# findings of a stored run. Render from the repo root with:
#
#     make && vhs assets/demo.tape
#
# The shell runs in a throwaway user+network namespace (unshare -rn) so the
# form only lists `lo` instead of the recording host's interfaces and
# addresses; being "root" there also skips the not-root warning.
#
# The scan itself is not shown (minutes, needs a live target). assets/demo-run
# holds the findings of a real run against a deliberately weak local TLS
# server (nginx with TLS 1.0/1.1 enabled), so the report is deterministic.
Output assets/demo.gif
Set Theme "Dracula"
Set Width 1000
Set Height 560
Set FontSize 14
Set TypingSpeed 30ms
Set Framerate 24
Set PlaybackSpeed 1

Hide
Type 'export PATH="$PWD/bin:$PATH"'
Enter
Type "exec unshare -rn sh -c 'ip link set lo up; exec bash'"
Enter
Sleep 0.5s
Type 'export PS1="> "'
Enter
Type "clear"
Enter
Show

# Interactive flow, prefilled from flags.
Type "sweep --customer acme --domain app.example.com"
Enter
Sleep 1.5s

# Page 1 (general): accept the prefilled values.
Enter
Enter
Enter
Enter
Sleep 0.5s

# Page 2 (scan settings): linger on the stage selection, then stop before
# the scan would start.
Sleep 2s
Ctrl+C
Sleep 0.3s
Hide
Type "clear"
Enter
Show

# Findings of a finished run.
Type "sweep report --run assets/demo-run --json /tmp/sweep-demo-report.json"
Enter
Sleep 4.5s
