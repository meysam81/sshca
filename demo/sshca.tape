# The README screencast. Run it through demo/record.sh: it builds sshca, makes
# the throwaway HOME and starts the sshd this tape logs in to.
Output assets/demo.gif
Output store/demo.mp4

Set Shell bash
Set FontFamily "JetBrains Mono"
Set FontSize 19
Set LineHeight 1.4
Set Width 1280
Set Height 800
Set Padding 36
Set WindowBar Colorful
Set BorderRadius 10
Set TypingSpeed 30ms
Set WaitPattern /\$\s*$/
Set WaitTimeout 30s
# The logo's ink and gold; the rest is Dracula, as in the listing screenshots.
Set Theme { "name": "sshca", "background": "#1C1917", "foreground": "#F8F8F2", "cursor": "#FCD34D", "selection": "#44475A", "black": "#21222C", "red": "#FF5555", "green": "#50FA7B", "yellow": "#F1FA8C", "blue": "#BD93F9", "magenta": "#FF79C6", "cyan": "#8BE9FD", "white": "#F8F8F2", "brightBlack": "#6272A4", "brightRed": "#FF6E6E", "brightGreen": "#69FF94", "brightYellow": "#FFFFA5", "brightBlue": "#D6ACFF", "brightMagenta": "#FF92DF", "brightCyan": "#A4FFFF", "brightWhite": "#FFFFFF" }

# Commands in gold (PS1 leaves the colour on, PS0 resets it before output).
# ssh reads its config from the passwd home, not $HOME, hence -F.
Hide
Type `export HOME="$DEMO_HOME" PATH="$DEMO_HOME/bin:$PATH" HISTFILE=/dev/null TZ=UTC; unset SSH_AUTH_SOCK; alias ssh='ssh -F ~/.ssh/config'; cd ~/.ssh; PS1=$'\e[1;38;2;252;211;77m$ ' PS2=$'\e[1;38;2;252;211;77m' PS0=$'\e[0m'; clear`
Enter
Show

Type "sshca sign --ca awskms:alias/ssh-ca --pubkey id_ed25519.pub \"
Enter
Type "    --principal alice --validity 8h --key-id alice@laptop \"
Enter
Type "    --extension permit-pty --extension permit-port-forwarding"
Sleep 400ms
Enter
Wait
Sleep 1s

Type "ssh-keygen -L -f id_ed25519-cert.pub"
Sleep 400ms
Enter
Wait
Sleep 4s

Type "ssh alice@server whoami"
Sleep 400ms
Enter
Wait
Sleep 3s
Screenshot store/demo.png
