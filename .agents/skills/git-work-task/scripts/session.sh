#!/bin/dash
# Source from the repository root in the shell that will perform source work.
# Running as a child process cannot change the calling shell's environment.
_git_work_script=".agents/skills/git-work-task/scripts/git_work.py"
if [ ! -f "$_git_work_script" ]; then
    printf 'error: run from repository root; missing %s\n' "$_git_work_script" >&2
    unset _git_work_script
    return 1
fi
if ! _git_work_tmp=$(/usr/bin/python3 -I -B "$_git_work_script" prepare-env); then
    unset _git_work_script _git_work_tmp
    return 1
fi
if ! export TMPDIR="$_git_work_tmp" TEMP="$_git_work_tmp" TMP="$_git_work_tmp"; then
    unset _git_work_script _git_work_tmp
    return 1
fi
unset _git_work_script _git_work_tmp
