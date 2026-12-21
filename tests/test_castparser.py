import json

from app.castparser import parse_cast

HEADER = {
    "version": 2, "width": 80, "height": 24, "timestamp": 1794528000,
    "srcNode": "laptop.tail1234.ts.net", "srcNodeID": "nSRC", "srcNodeUser": "alice@example.com",
    "env": {"TERM": "xterm-256color"}, "sshUser": "alice", "localUser": "alice", "connectionID": "conn-1",
}
ON, OFF = "\x1b[?2004h", "\x1b[?2004l"


def cast(events, **header):
    lines = [json.dumps(dict(HEADER, **header))]
    lines += [json.dumps([round(0.1 * (i + 1), 2), "o", data]) for i, data in enumerate(events)]
    return lines


def typed(text):
    return list(text)


def commands(lines):
    return [(c.command, c.method) for c in parse_cast(lines)[1]]


def bash_prompt(prompt="alice@web1:~$ "):
    return ON + prompt


BASH_ENTER = "\r\n" + OFF + "\r"


def test_bash_commands():
    events = [bash_prompt()] + typed("ls -la") + [BASH_ENTER + "total 0\r\n", bash_prompt()] \
        + typed("whoami") + [BASH_ENTER + "alice\r\n", bash_prompt()]
    assert commands(cast(events)) == [("ls -la", "bracketed-paste"), ("whoami", "bracketed-paste")]


def test_bash_backspace_gives_final_line():
    events = [bash_prompt()] + typed("cat /etc/passwdd") + ["\b\x1b[K"] + [BASH_ENTER]
    assert commands(cast(events)) == [("cat /etc/passwd", "bracketed-paste")]


def test_bash_empty_enter_is_ignored():
    events = [bash_prompt(), BASH_ENTER, bash_prompt()] + typed("id") + [BASH_ENTER]
    assert commands(cast(events)) == [("id", "bracketed-paste")]


def test_command_containing_prompt_characters():
    events = [bash_prompt("root@db:/var/log# ")] + typed("echo $HOME > /tmp/x # note") + [BASH_ENTER]
    assert commands(cast(events)) == [("echo $HOME > /tmp/x # note", "bracketed-paste")]


def test_bash_wrapped_command():
    long_cmd = "echo " + "a" * 100
    events = [bash_prompt()] + typed(long_cmd) + [BASH_ENTER]
    assert commands(cast(events)) == [(long_cmd, "bracketed-paste")]


def test_bash_tab_completion_listing():
    events = [bash_prompt()] + typed("cat fo") + [
        "\r\nfoo.txt  food.txt\r\n" + "alice@web1:~$ cat fo", "o", ".txt", BASH_ENTER]
    assert commands(cast(events)) == [("cat foo.txt", "bracketed-paste")]


def test_zsh_commands():
    prompt = "\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m" + " " * 79 + "\r \r\x1b[0m\x1b[Jalice@mac ~ % \x1b[K" + ON
    events = [prompt] + typed("uname -a") + [OFF + "\r\r\n", "Darwin\r\n", prompt] + typed("exit") + [OFF + "\r\r\n"]
    assert commands(cast(events)) == [("uname -a", "bracketed-paste"), ("exit", "bracketed-paste")]


def test_fullscreen_editor_is_not_a_command():
    events = [bash_prompt()] + typed("vim x") + [
        BASH_ENTER, "\x1b[?1049h" + ON + "~\r\n~ some file text", OFF + "\x1b[?1049l", bash_prompt()]
    assert commands(cast(events)) == [("vim x", "bracketed-paste")]


def test_prompt_regex_fallback_without_bracketed_paste():
    events = ["Welcome to Ubuntu\r\n", "bob@old:~$ "] + typed("uname -a") + ["\r\n", "Linux\r\n", "bob@old:~$ "] \
        + typed("idd") + ["\b \b", "\r\n", "uid=1000(bob)\r\n", "$ "] + typed("ps") + ["\r\n"]
    assert commands(cast(events)) == [
        ("uname -a", "prompt-regex"), ("id", "prompt-regex"), ("ps", "prompt-regex")]


def test_exec_session_uses_header_command():
    lines = cast(["Linux\r\n"], command="uname -a", width=0, height=0)
    assert commands(lines) == [("uname -a", "exec")]


def test_escape_sequence_split_across_events():
    events = ["\x1b[?20", "04halice@web1:~$ "] + typed("pwd") + ["\r\n\x1b[?2004", "l\r/home/alice\r\n"]
    assert commands(cast(events)) == [("pwd", "bracketed-paste")]


def test_garbage_and_partial_lines_are_skipped():
    lines = cast([bash_prompt()] + typed("id") + [BASH_ENTER])
    lines.insert(2, "not json")
    lines.append('[9.9, "o", "trunc')
    assert commands(lines) == [("id", "bracketed-paste")]
