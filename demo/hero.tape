# psql with two settings. The first one gives the password to a fake server, and the second one does not.
Output tmp/hero.mp4
Source demo/look.tape
Set Width 1100
Set Height 1000

Hide
Type "export PATH=$PWD/.venv/bin:$PATH PS1='$ ' && clear"
Enter
Sleep 1s
Show

Sleep 500ms
Type "decoyserver postgres -- psql '{url}?sslmode=require' -c 'select 1'"
Sleep 400ms
Enter
Wait+Screen@60s /fixes.md/
Sleep 4s
Type "decoyserver postgres -- psql '{url}?sslmode=verify-full' -c 'select 1'"
Sleep 400ms
Enter
Wait+Screen@60s /limits.md/
Sleep 4s
