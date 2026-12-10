pushd  %~dp0
xcopy /d /y /e /EXCLUDE:%~dp0..\XCOPY_EXCLUDE.TXT+%~dp0xcopy_exclude.txt C:\Users\amol\Documents\Codex\2026-11-29\new-chat\outputs %~dp0 %*
popd
