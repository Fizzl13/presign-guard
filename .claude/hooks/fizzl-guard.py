#!/usr/bin/env python3
"""Fizzl guard: a PreToolUse hook that enforces Frits's standing rules in the tool path itself, so they don't depend
on the model remembering them (the same idea as x402-safe-fetch: the check sits in the payment path, not in the model).

It reads the hook's JSON on stdin and answers with a permission decision:
  deny  never allowed, whatever was said in the chat (wallet and agent keys, .env files, paying and money-moving
        tools, publishing or posting as Frits, writes to other people's GitHub repos, Render and Railway writes,
        Sentry issue changes, `pkill -f`, a force-push);
  ask   allowed only after Frits approves the prompt himself (the paying workflows index-payment, spot-buy and
        buy-check, npm publish, paid generation on Higgsfield, Monid, fal.ai, vidIQ and OpenSEO, Zapier writes,
        Kopula posts, and Zapier's YouTube upload, unlisted or private: that tool is refused for a public one);
  (no output) everything else goes on as usual.

A Bash command is read the way the shell reads it, and every command in it is judged on its own: on each line, inside
$(...), behind `timeout` or `xargs`, in `bash -c "..."` and in a heredoc that goes to a shell. It is a net against slips, not
a lock: what a script file, another language, a variable, an alias, `ssh` or `env -S` holds isn't read, and neither is a
command behind a heredoc's end word on the same line, inside a $(...).

Rules from fizzl-brain (CLAUDE.md, rules.md). Tested by .claude/hooks/test_fizzl_guard.py.
"""
import bisect
import json
import re
import sys

# Secret names whose values must never be read or used in a session. Matched only where a command would use the
# value ($NAME, ${NAME}, printenv NAME, process.env.NAME, os.environ...NAME), so a grep for the name in docs still runs.
SECRET_NAMES = [
    "BUY_WALLET_KEY", "SPOT_BUY_KEY", "XLAYER_DEPLOY_KEY", "CONCORDIUM_ANCHOR_KEY", "CONCORDIUM_ANCHOR_ACCOUNT",
    "WATCH_OWNER_KEY", "EXAM_SIGNING_KEY", "AGENT_PRIVATE_KEY", "OPERATOR_PRIVATE_KEY", "PASS_SALE_KEY", "DRAFT_KEY",
    "USAGE_LOG_SALT", "TELEGRAM_BOT_TOKEN",
]
_names = "|".join(SECRET_NAMES)
SECRET_USE = re.compile(
    rf"(\$\{{?({_names})\b|printenv\s+({_names})\b|process\.env(\.|\[['\"])({_names})\b|os\.(environ|getenv)\W+({_names})\b|\benv\s*\|\s*grep\s+[-\w\s]*({_names})\b)"
)
# A Fizzl Agent Wallet agent key pasted into a command.
AGENT_KEY = re.compile(r"\bawk_[A-Za-z0-9_-]{16,}")

# Processes are killed by PID only: `pkill -f <pattern>` matches whole command lines, this session's own tools
# included (it happened once, 21 Nov 2026).
PKILL_F = (re.compile(r"\bpkill\b"), re.compile(r"\s(-(?=[A-Za-z]*f)[A-Za-z]+|--full)\b"))
# Pushed history is never rewritten: no --force, --force-with-lease, -f (alone or in a cluster) or +refspec.
FORCE_PUSH = (re.compile(r"\bgit\b"), re.compile(r"\bpush\b"),
              re.compile(r"\s(--force(-with-lease|-if-includes)?\b|-(?=[A-Za-z]*f)[A-Za-z]+\b|\+\S)"))
F_FLAG = re.compile(r"-(?=[A-Za-z]*f)[A-Za-z]+")

# Workflows that spend real money from the spot-buy wallet: only on Frits's word ("Index", "Doe testkopen").
PAYING_WORKFLOW = re.compile(r"\b(index-payment|spot-buy|buy-check)\.ya?ml\b")
DISPATCH = re.compile(r"(/dispatches\b|workflow\s+run\b|run_workflow)")
NPM_PUBLISH = re.compile(r"\bnpm\s+publish\b")
# .env files hold keys. The command is split into its separate commands and words (_scan), so a key file is found
# whatever reads it (cat, a dot-source, python -c "open('.env')", sort < .env, git show REV:.env ...), while
# .env.example / .sample / .template / .dist, writing one (cp .env.example .env, cat > .env), a grep pattern and plain
# text (echo, a commit message, gh) are fine.
ENV_NAME = re.compile(r"^\.env(?:[.*?\[][^/]*)?$")
ENV_SAFE = re.compile(r"\.(example|sample|template|dist)$")
ENV_IN_TEXT = re.compile(r"(?:^|:-|[\s/'\"=:(<@{,])(\.env(?:\.[\w.*-]+)?)(?=$|[\s'\";|&)>*,{}])")
NO_READ = {"echo", "printf", "ls", "stat", "test", "[", "[[", "rm", "chmod", "chown", "file", "realpath", "basename",
           "dirname", "wc", "gh", "touch", "mkdir"}
WRITE_DEST = {"cp", "mv", "install", "ln"}
PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg", "jq"}
FILTER_FILE = re.compile(r"-[A-Za-z]*f|--from-file")  # jq: its filter is in a file
EXCLUDES = {"tar", "rsync", "grep"}
EXCLUDE = re.compile(r"--exclude(-dir)?(=.*)?", re.S)  # a file they leave out
GH_TEXT = {"-q", "--jq"}  # what comes after these is a filter
GIT_READS = {"show", "cat-file", "blame", "grep", "diff", "log"}
GH_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
GH_READ_PORCELAIN = {"view", "list", "status", "diff", "checks", "clone", "checkout", "download"}


def _env_file(word):
    base = word.rstrip("/").split("/")[-1].split(":")[-1]
    return bool(ENV_NAME.match(base)) and not ENV_SAFE.search(base)


def _env_text(word):
    return any(not ENV_SAFE.search(m.group(1)) for m in ENV_IN_TEXT.finditer(word))


# How the shell reads a command: ordinary characters outside and inside double quotes, $'...', a redirection, what ends a
# command, the word that ends a heredoc, and FOO=bar in front of a command.
PLAIN = re.compile(r"[^\s\\'\"`$;&|<>()#]+")
PLAIN_QUOTED = re.compile(r"[^\"\\$`]+")
PLAIN_IN_BRACES = re.compile(r"[^\\'\"`$}]+")
ANSI_QUOTED = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
ANSI_ESCAPE = re.compile(r"\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|(.))", re.S)
ANSI_LETTERS = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
                "\\": "\\", "'": "'", '"': '"', "?": "?"}
# A sum: << in it, $((1<<20)) or ((n<<=2)), starts no heredoc.
SUM = re.compile(r"\$?\(\((?:[^()'\"`\\\n$]|\$(?!\()|\((?:[^()'\"`\\\n$]|\$(?!\())*\))*\)\)")
REDIRECT = re.compile(r"&>>?|<<<|[<>][<>|&]?")
SEPARATOR = re.compile(r"\|\|?|&&?|;+")
HEREDOC = re.compile(r"<<(-?)[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s'\"\\;&|<>()`])+)")
ASSIGN = re.compile(r"[A-Za-z_]\w*(\[[^]]*\])?\+?=")
# What can stand before a command: words of the shell, and programs that start the command behind them, with their options that
# take a value and the number of words (a duration, a lock file) before that command.
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "coproc"}
WRAPPERS = {
    "timeout": ("-k --kill-after -s --signal", 1), "env": ("-u --unset -C --chdir", 0), "nohup": ("", 0), "command": ("", 0),
    "builtin": ("", 0), "exec": ("-a", 0), "time": ("-f --format -o --output", 0), "nice": ("-n --adjustment", 0),
    "ionice": ("-c --class -n --classdata", 0), "setsid": ("", 0), "stdbuf": ("-i --input -o --output -e --error", 0),
    "sudo": ("-u --user -g --group -h --host -p --prompt -C -D --chdir -R -r -t -T -U", 0), "doas": ("-u -C", 0),
    "flock": ("-w --timeout -E --conflict-exit-code", 1),
    "xargs": ("-I -n --max-args -P --max-procs -L --max-lines -d --delimiter -a --arg-file -s --max-chars -E", 0),
}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
INPUT = {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
CLOSERS = {"}", "done", "fi", "esac"}  # the end of several commands that write to one pipe
# Programs that read their script from their input, so that it isn't what they write; not when one is given (-c, a file).
OTHER_LANGUAGE = re.compile(r"(python|node|perl|ruby|php)[\d.]*")
SCRIPT_GIVEN = re.compile(r"-[A-Za-z]*[cemnprE].*|--(eval|print).*|[^-].*", re.S)
NAMERS = {"ls", "echo", "printf", "realpath", "basename"}  # what they write in a $(...) can be a file's name
FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}
GIT_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
MAX_READ = 2_000_000  # characters and words, with those of a command inside a command counted again


class _Unreadable(Exception):
    pass


class _Op(str):
    """A redirection (<, >, <<<, or 2> for another output than the ordinary one), so that a quoted ">" stays a word."""


class _Cmd:
    """One command: its words, its heredocs as [text, taken literally], and the command whose output it reads."""

    def __init__(self, reads=None):
        self.words, self.docs, self.reads, self.inside = [], [], reads, False  # inside: of a $(...), `...` or <(...)

    def split(self):
        """Its words without redirections, the files it reads with <, and the texts it reads with <<<."""
        args, files, texts, op = [], [], [], None
        for w in self.words:
            if isinstance(w, _Op):
                op = w
            elif op is None:
                args.append(w)
            else:
                if op in ("<", "<<<"):
                    (files if op == "<" else texts).append(w)
                op = None
        return args, files, texts


class _Level:
    """Where the reader is: in the command line itself, or inside a $(...), `...`, <(...) or ${...} of it."""

    def __init__(self, close=None, quoted=False, start=0):
        self.close, self.quoted, self.start = close, quoted, start
        self.said = "$()"  # what stands for this $(...) in the word around it; <() for a <(...), which is a file
        self.cmd, self.word, self.opened, self.parens, self.cases = _Cmd(), None, 0, 0, 0

    def add(self, text):
        if self.word is None:
            self.word = []
        self.word.append(text)

    def end_word(self):
        if self.word is not None:
            self.cmd.words.append("".join(self.word))
            self.word = None


def _scan(s, text=False):
    """The commands in a piece of shell, and what comes after a quote or ${ that never ends. text: a heredoc's text, in which only
    $(...) and `...` run."""
    cmds, stack, waiting, lines, lost, rest = [], [], [], None, [], False
    at = _Level(quoted=text)

    def end(piped=False):
        at.end_word()
        first = "".join(at.cmd.words[(k := _start(at.cmd.words)):k + 1])
        at.cases += (first == "case") - (first == "esac")  # in a case the ) after a pattern closes nothing
        if first in NAMERS and stack:
            at.said = " ".join([at.said, *at.cmd.words[k + 1:]])[:200]
        at.cmd.inside = bool(stack)
        if at.cmd.words or at.cmd.docs or piped:
            cmds.append(at.cmd)
            at.cmd = _Cmd(at.cmd if piped else None)

    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "`" and at.close == "`":
            end()
            said = at.said
            at = stack.pop()
            at.add(said)
            i += 1
        elif (c == "$" or c == "(" and not at.quoted and at.close != "}") and "<<" in (sum := SUM.match(s, i) or [""])[0]:
            at.add("$(())")
            i = sum.end()
        elif s.startswith("${", i) and (stack or not text):
            stack.append(at)
            at = _Level(close="}", start=i + 2)
            i += 2
        elif c == "`" or s.startswith("$(", i) or (c in "<>" and not at.quoted and at.close != "}" and s.startswith("(", i + 1)):
            stack.append(at)
            at = _Level(close="`" if c == "`" else ")")
            if c in "<>":
                at.said = "<()"
            i += 1 if c == "`" else 2
        elif at.quoted:
            m = PLAIN_QUOTED.match(s, i)
            if m:
                at.add(m.group())
                i = m.end()
            elif c == "\\" and i + 1 < n:
                at.add("" if s[i + 1] == "\n" else s[i + 1] if s[i + 1] in "$`\"\\" else s[i:i + 2])
                i += 2
            else:
                if c == '"' and (stack or not text):
                    at.quoted = False
                else:
                    at.add(c)
                i += 1
        elif c == "}" and at.close == "}":
            inside = "".join(at.word or [])
            at = stack.pop()
            at.add("${" + inside + "}")
            i += 1
        elif at.close == "}" and c not in "\\'\"$":  # a space, a # or a ; ends nothing here
            m = PLAIN_IN_BRACES.match(s, i)
            at.add(m.group())
            i = m.end()
        elif c == "\n":
            end()
            i += 1
            for doc, stop, tabs in waiting:
                if lines is None:
                    lines = _lines(s)
                stops = lines[tabs].get(stop, ([], []))
                starts = stops[0]
                k = bisect.bisect_left(starts, i)
                if not doc[1] and starts[k:k + 1] != [i]:  # not the end where the line before it goes on
                    starts = stops[1]
                    k = bisect.bisect_left(starts, i)
                # In a $(...) the end may also have the ) behind it on its line: EOF)
                ends = lines[tabs + at.close].get(stop, ([], []))[not doc[1]] if at.close in (")", "`") else []
                e = bisect.bisect_left(ends, i)
                if e < len(ends) and (k == len(starts) or ends[e] < starts[k]):
                    doc[0] = s[i:ends[e]]
                    i = s.index(stop, ends[e]) + len(stop)
                    break
                if k < len(starts):
                    doc[0] = s[i:starts[k]]
                    i = s.find("\n", starts[k]) + 1 or n
                elif not rest:  # without an end the rest is its text, and read as commands as well
                    doc[0] = s[i:]
                    rest = True
            waiting = []
        elif c.isspace():
            at.end_word()
            i += 1
        elif c == "\\":
            if i + 1 < n and s[i + 1] != "\n":
                at.add(s[i + 1])
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                lost, j = [i + 1], n
            at.add(s[i + 1:j])
            i = j + 1
        elif c == '"':
            at.quoted, at.opened = True, i + 1
            at.add("")
            i += 1
        elif c == "$":
            m = ANSI_QUOTED.match(s, i)
            at.add(ANSI_ESCAPE.sub(_ansi, m.group(1)) if m else "" if s.startswith('$"', i) else c)
            i = m.end() if m else i + 1
        elif c == "#":
            if at.word is None:
                ends = [j for j in (s.find("\n", i), s.find("`", i) if at.close == "`" else -1) if j >= 0]
                i = min(ends) if ends else n
            else:
                at.add(c)
                i += 1
        elif c in "<>" or s.startswith("&>", i):
            number = "".join(at.word or [])
            if number.isdigit():
                at.word = None  # 2>file
            at.end_word()
            m = HEREDOC.match(s, i)
            if m:
                stop = re.sub(r"['\"\\]", "", m.group(2))
                at.cmd.docs.append(["", stop != m.group(2)])
                waiting.append((at.cmd.docs[-1], stop, m.group(1)))
            else:
                m = REDIRECT.match(s, i)
                at.cmd.words.append(_Op("<<<" if m.group() == "<<<" else "<" if c == "<" else "2>" if number.isdigit() and number != "1" else ">"))
            i = m.end()
        elif c == "(":
            end()
            at.parens += 1
            i += 1
        elif c == ")":
            end()
            i += 1
            if at.close == ")" and not at.parens and at.cases <= 0:
                said = at.said
                at = stack.pop()
                at.add(said)
            else:
                at.parens = max(0, at.parens - 1)
        elif c in ";&|":
            m = SEPARATOR.match(s, i)
            end(m.group() == "|")
            i = m.end()
        else:
            m = PLAIN.match(s, i)
            at.add(m.group())
            i = m.end()
    never = [level.start if level.close == "}" else level.opened for level in (stack + [at])[text:] if level.close == "}" or level.quoted]
    lost = min([*never, *lost], default=n)
    while stack:
        if at.close != "}":
            end()
        at = stack.pop()
    if not text:
        end()
    return cmds, s[lost:]


def _start(words, i=0):
    """Where the command itself starts, behind words like `then`, a function's name and FOO=bar."""
    while i < len(words) and (words[i] in KEYWORDS or words[i] == "function" or ASSIGN.match(words[i])):
        i += 2 if words[i] == "function" else 1
    return i


def _ansi(m):
    """What a backslash in $'...' stands for."""
    octal, *hexes, letter = m.groups()
    if letter is not None:
        return ANSI_LETTERS.get(letter, "\\" + letter)
    code = int(octal, 8) & 0xFF if octal else int(next(h for h in hexes if h), 16)
    return chr(code) if code < 0x110000 else ""


def _lines(s):
    """Where each line starts, by its text (as it is, and without the tabs before it), and by its text before a ) or a `: all of
    them, and those that don't go on from the line before, which has an odd number of backslashes at its end then."""
    found, start, goes_on = {tabs + close: {} for tabs in ("", "-") for close in ("", ")", "`")}, 0, False
    for line in s.split("\n"):
        for tabs, words in (("", line), ("-", line.lstrip("\t"))):
            for close in ("", ")", "`"):
                if close not in words:
                    continue
                every, whole = found[tabs + close].setdefault(words[:words.index(close)].rstrip() if close else words, ([], []))
                every.append(start)
                if not goes_on:
                    whole.append(start)
        start += len(line) + 1
        goes_on = (len(line) - len(line.rstrip("\\"))) % 2 == 1
    return found


def _options(words, valued=()):
    """Where the options after a program's name end. Of short ones in one word (-rI) the first that takes a value takes the rest
    of that word, or else the next word."""
    i = 1
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        w = words[i]
        if w[1] != "-":
            w = next((w[k:] for k in range(1, len(w)) if "-" + w[k] in valued), "")
            i += 2 if len(w) == 1 else 1
        else:
            i += 2 if w in valued else 1
    return i


def _behind(words, spend):
    """What a command runs: the commands (also the one behind `timeout`, `xargs` or `find -exec`), the texts it runs as a
    script (`bash -c`, `eval`), and whether it reads a script from its input."""
    cmds, scripts, reads, todo = [], [], False, [(words, 0)]
    while todo:
        words, start = todo.pop()
        start = _start(words, start)
        if start >= len(words):
            continue
        spend(len(words) - start)
        words = words[start:]
        name = words[0].split("/")[-1]
        if name in WRAPPERS:
            valued, before = WRAPPERS[name]
            i = _options(words, valued.split()) + before
            todo.append((words, i))
            words = words[:i]
        elif name in SHELLS:
            i, runs = 1, False
            while i < len(words) and words[i][:1] in ("-", "+"):
                o = words[i]
                letters = "" if o.startswith("--") else o[1:]
                runs = runs or (o[0] == "-" and "c" in letters)
                reads = reads or "s" in letters
                i += 2 if "o" in letters.lower() or o in ("--rcfile", "--init-file") else 1
                if o in ("-", "--"):
                    break
            if runs:
                scripts += words[i:i + 1]
                words = words[:i] + words[i + 1:]
            else:
                reads = reads or i >= len(words) or words[i] in INPUT
                scripts += [w for w in words[i:i + 1] if w.startswith("<()")]  # bash <(echo "...")
        elif name in ("source", "."):
            reads = reads or words[1:2] != [] and words[1] in INPUT
            scripts += [w for w in words[1:2] if w.startswith("<()")]
        elif name in ("eval", "watch"):
            i = _options(words, ["-n", "--interval"] if name == "watch" else ())
            scripts.append(" ".join(words[i:]))
            words = words[:i]
        elif name == "trap":
            i = _options(words)
            scripts += words[i:i + 1]
            words = words[:i]
        elif name == "find":
            todo += [(words, i + 1) for i, w in enumerate(words) if w in FIND_RUNS]
        cmds.append(words)
    return cmds, scripts, reads


def _as_read(doc, literal):
    """A heredoc's text as the shell that it goes to gets it."""
    return doc if literal else re.sub(r"\\([$`\\\n])", lambda m: m.group(1).strip(), doc)


def _commands(cmd):
    """Every command in a Bash command, as its words and the files it reads with <."""
    found, todo, left = [], [(cmd, False)], MAX_READ

    def spend(n):
        nonlocal left
        left -= n
        if left < 0:
            raise _Unreadable

    def said(c):
        """What a command writes, as far as it can be read here: its heredocs and <<<, and the words of an echo or printf."""
        args, _, texts = c.split()
        if any(isinstance(w, _Op) and w == ">" for w in c.words):  # it goes into a file
            return []
        behind = _behind(args, spend)[0]
        for w in behind:
            before = w[1:w.index("-")] if "-" in w else w[1:]
            if OTHER_LANGUAGE.fullmatch(w[0].split("/")[-1]) and not any(SCRIPT_GIVEN.fullmatch(x) for x in before):
                return []
        for w in behind:
            if w[0] in ("echo", "printf"):
                words = [x.replace("\\n", "\n") for x in w[_options(w):]]
                texts += [" ".join(words)] + (["\n".join(words[1:])] if w[0] == "printf" else [])
        return [_as_read(*doc) for doc in c.docs] + texts

    while todo:
        piece, text = todo.pop()
        spend(len(piece) + 100)
        cmds, lost = _scan(piece, text)
        if lost:
            todo.append((lost, False))
        whole = inner = False  # a shell runs what several commands here write; or what those in a $(...) write
        for c in cmds:
            args, files, texts = c.split()
            behind, scripts, reads = _behind(args, spend)
            found += [(words, []) for words in behind]
            if files:
                found.append((behind[0][:1] if behind else [], files))
            if reads:
                scripts += [_as_read(*doc) for doc in c.docs] + texts
                before = c.reads
                while before:  # echo "..." | bash, cat <<EOF | tee x | bash
                    spend(len(before.words) + 1)
                    scripts += said(before)
                    whole = whole or not (first := before.split()[0]) or first[0] in CLOSERS
                    before = before.reads
            inner = inner or any("$()" in script or "<()" in script for script in scripts)
            todo += [(doc, True) for doc, literal in c.docs if not literal] + [(script, False) for script in scripts]
        if whole or inner:
            todo += [(script, False) for c in cmds if whole or c.inside for script in said(c)]
    return found


def _git_sub(seg):
    """Where git's subcommand is in its words, or None."""
    i = 1
    while i < len(seg) and seg[i].startswith("-"):
        i += 2 if seg[i] in GIT_VALUED else 1
    return i if i < len(seg) else None


def _env_read(seg, files):
    cmd0 = seg[0].split("/")[-1] if seg else ""
    if cmd0 == "gh":  # a file that it sends or asks for (-f .env, x=@.env, .../contents/.env), not a text about one
        words = [w.split("?")[0] for before, w in zip(seg, seg[1:]) if before not in GH_TEXT and seg[1] != "search"]
        return any(_env_file(re.split("[=@]", w)[-1]) for w in files + words if not re.search(r"\s", w))
    if cmd0 in NO_READ:
        return False
    first = 1
    if cmd0 == "git":
        sub = _git_sub(seg)
        if sub is None or seg[sub] not in GIT_READS:
            return False
        first = sub + 1
    args = [i for i in range(first, len(seg)) if not seg[i].startswith("-")]
    skip = {0} if cmd0 != "." else set()
    if cmd0 in WRITE_DEST and args:
        skip.add(args[-1])
    pattern = cmd0 in PATTERN_FIRST and not (cmd0 == "jq" and any(FILTER_FILE.fullmatch(w) for w in seg))
    if args and (pattern or (cmd0 == "git" and seg[first - 1] == "grep")):
        skip.add(args[0])
    for i, w in enumerate(seg if cmd0 in EXCLUDES else []):
        if m := EXCLUDE.fullmatch(w):
            skip |= {i} if m.group(2) else {i, i + 1}
    return any(_env_file(w) or _env_text(w) for w in files + [w for i, w in enumerate(seg) if i not in skip])


def _pkill_f(seg):
    return seg[0].split("/")[-1] == "pkill" and any(F_FLAG.fullmatch(w) or w == "--full" for w in seg[1:])


def _force_push(seg):
    sub = _git_sub(seg) if seg[0].split("/")[-1] == "git" else None
    return sub is not None and seg[sub] == "push" and any(w.startswith(("--force", "+")) or F_FLAG.fullmatch(w) for w in seg[sub + 1:])


def _in_order(text, words):
    """Whether one line, up to a separator, has these words in this order."""
    for part in re.split(r"[;&|\n]", text):
        at = 0
        for word in words:
            m = word.search(part, at)
            if not m:
                break
            at = m.end()
        else:
            return True
    return False


def _gh_other_repo_write(seg):
    """True when this command writes to a GitHub repo that isn't Fizzl13's (or one it can't tell)."""
    if len(seg) < 2 or seg[0].split("/")[-1] != "gh":
        return False
    sub = seg[1]
    if sub == "api":
        method, fields, endpoint, mutation = None, False, None, False
        i = 2
        while i < len(seg):
            w = seg[i]
            m = re.match(r"^(-X|--method)(=?)(.*)$", w)
            if m:
                if m.group(3):
                    method = m.group(3).upper()
                elif i + 1 < len(seg):
                    method = seg[i + 1].upper()
                    i += 1
            elif re.match(r"^(--field|--raw-field|--input)=", w) or re.match(r"^-[fF].", w):
                fields = True
                mutation = mutation or "mutation" in w
            elif w in ("-f", "-F", "--field", "--raw-field", "--input"):
                fields = True
                if i + 1 < len(seg):
                    mutation = mutation or "mutation" in seg[i + 1]
                i += 1
            elif w in ("-H", "--header", "-q", "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"):
                i += 1
            elif not w.startswith("-") and endpoint is None:
                endpoint = w
            i += 1
        if not (method in GH_WRITE_METHODS or (method is None and fields)) or endpoint is None:
            return False
        if endpoint == "graphql":
            return mutation
        ep = re.sub(r"^https?://api\.github\.com/", "", endpoint, flags=re.I).lstrip("/")
        m = re.match(r"^repos/([^/]*)/", ep, re.I)
        if not m:
            return False
        return m.group(1).lower() != "fizzl13" or ".." in ep
    if sub in ("pr", "issue", "release", "repo", "gist"):
        action = seg[2] if len(seg) > 2 else ""
        if action in GH_READ_PORCELAIN:
            return False
        repo = None
        for j, w in enumerate(seg):
            if w in ("-R", "--repo") and j + 1 < len(seg):
                repo = seg[j + 1]
            elif w.startswith("--repo="):
                repo = w.split("=", 1)[1]
        return not (repo and repo.split("/")[0].lower() == "fizzl13")
    return False

# MCP tools.
RENDER_READ = re.compile(r"^mcp__Render__(list_|get_)")
COINBASE_READ = re.compile(
    r"^mcp__Coinbase__coinbase_(balance|fees|products_|orders_(get|list|fills|preview|edit_preview)|portfolios_(get|list)"
    r"|settlements_list|convert_(get|quote)|x402_resources|feedback_submit)"
)
# Railway: reading status, logs, metrics, deploys and docs is fine; anything that deploys, changes, creates or deletes
# is Frits's. Variables and bucket credentials can carry secret values, so they are not read either.
RAILWAY_READ = re.compile(
    r"^mcp__Railway__(whoami|list-(projects|services|deployments|domains|workspaces|webhooks|feature-flags|tcp-proxies|traces"
    r"|beta-features|cloud-agent-models|cloud-agent-tasks)|get-(status|logs|staged-changes|service-config|service-metrics"
    r"|deployment-diagnosis|trace|tracing|tracing-coverage|feature-flag|function-source-code|cloud-agent-transcript)"
    r"|describe-(environment|service|template)|environment-status|domain-status|http-(error-rate|requests|response-time)"
    r"|search-(docs|templates)|fetch-docs|check-cloud-agent-task)$"
)
# Railway set-up steps Frits may approve one by one (14 Nov 2026: "Doe jij het klikwerk maar"): a project, a service,
# its source, settings and domain, and deploying it. Variables, credentials and deleting stay his.
RAILWAY_SETUP = re.compile(
    r"^mcp__Railway__(create-project|create-service|create-deployment|connect-service-source|update-service|generate-domain"
    r"|accept-deploy|redeploy|restart-service)$"
)
SENTRY_CHANGE = re.compile(r"^mcp__Sentry__(update_|delete_|link_issue|unlink_issue|add_issue_note)")
SENTRY_CREATE = re.compile(r"^mcp__Sentry__create_")
# Tools that move money from a wallet: never (Frits signs and sends himself).
MONEY_TOOL = re.compile(
    r"^mcp__(Fizzl_wallet__swap_tokens|WalletConnect__(send_transfer|swap_execute|swap_assets|confirm_action)"
    r"|Monid_MCP__monid_topup)$"
)
# A video on Frits's own YouTube channel, with these two Zapier tools only (24 Dec 2026: "Ja pas regel aan"): he approves each
# upload and each thumbnail. The upload tool is refused for a public video: it goes up unlisted (or private) first.
YOUTUBE_UPLOAD = "mcp__Zapier__youtube_upload_video"
YOUTUBE_THUMBNAIL = "mcp__Zapier__youtube_update_video_thumbnail"
YOUTUBE_HIDDEN = ("unlisted", "private")
# Publishing or posting as Frits (TikTok, social accounts, ads, comments, YouTube through any other tool): he posts himself.
POSTING_TOOL = re.compile(
    r"^mcp__(Zapier__youtube_(upload_video|update_video_thumbnail)|Higgsfield__((tiktok_publish|tiktok_prepare_publish"
    r"|meta_ads_write|participate_in_contest|confirm_project_publication_review|update_project_publication)$|publish_)"
    r"|vidIQ__vidiq_(social_post_publish|reply_to_comment"
    r"|youtube_comment_remove|video_upload|update_video|update_video_thumbnail|link_publish)"
    r"|Picsart_Media_Studio__picsart_social_(publish|connect|disconnect))"
)
# Paid services: only after a cost estimate and Frits's yes (Monid, fal.ai, vidIQ credits, OpenSEO).
PAID_TOOL = re.compile(
    r"^mcp__(Monid_MCP__monid_run|Fal_MCP__(run_model|submit_jobs)|vidIQ__vidiq_(generate_video|image_generate"
    r"|audio_generate|voiceover_generate|sound_effect_generate|generate_music|media_upscale|generate_thumbnail"
    r"|refine_thumbnail|motion_graphics|compose|compose_update|edit_media|generate_clips|audio_separate_stems"
    r"|media_remove))$"
)
OPENSEO_READ = re.compile(r"^mcp__OpenSEO__(whoami|list_|get_|estimate_)")
# Sending or posting through Zapier or Kopula speaks for Frits: he approves each one (Strato drafts stay allowed).
# Every Zapier tool that isn't a read can send, create or change something as Frits (also each enabled action's own
# tool, such as a calendar invite). Strato drafts are allowed.
ZAPIER_READ = re.compile(
    r"^mcp__Zapier__(list_|get_|inspect_|discover_|search_|check_|read_vfs_|execute_zapier_read_action$"
    r"|imap_by_zapier_(find_email|create_draft_email|new_email|new_mailbox)$|youtube_make_api_get_request$"
    r"|google_calendar_(find_|get_|retrieve_|new_)|show_task_usage)"
)
KOPULA_WRITE = re.compile(
    r"^mcp__Kopula__(post_|ask_|answer_|connect$|send_|create_|edit_|delete_|vote_|follow_|unfollow_|invite_to_circle"
    r"|new_invite_link|join_|leave_|publish_|set_|show_interest|report$|skip_question|archive_|unarchive_"
    r"|remove_member|accept_|decline_|mark_|suggest_company|revive_circle|match_step)"
)

# x402_pay, but not x402_payee_check (x402 Doctor's free payee check never pays).
PAYING_TOOL = re.compile(r"(pay_x402|x402_pay(?!ee)|x402_buy|safe_buy|paypal_.*pay|coinbase_transfer)", re.I)
HIGGSFIELD_READ = re.compile(
    r"^mcp__Higgsfield__(get_|list_|show_|models_explore|balance|jobs_wait|transactions|job_display|search_|"
    r"apps_search|apps_describe|gpu_list_|gpu_explore|gpu_my|gpu_job_quote|gpu_job_status|gpu_rental_logs|"
    r"ads_studio_(get_|list_|quote|story_presets|story_recipe)|video_analysis_(jobs|status)|website_status|"
    r"scene_builder_3d_(get_|list_|query_python|search_assets|show_scene))"
)


def decide(tool, inp):
    """Return (decision, reason) or None."""
    if tool == "Read":
        if _env_file(str(inp.get("file_path", ""))):
            return "deny", "Fizzl rule: .env files hold keys and are never read in a session (.env.example is fine)."
        return None
    if tool == "Bash":
        cmd = str(inp.get("command", "")).replace("\\\n", " ")  # a line that goes on on the next one
        if SECRET_USE.search(cmd):
            return "deny", "Fizzl rule: wallet, agent and service keys are never read or used in a session (Frits sets them himself)."
        if AGENT_KEY.search(cmd):
            return "deny", "Fizzl rule: an agent key (awk_...) is never pasted or used in a session."
        found = _commands(str(inp.get("command", "")))
        segs = [seg for seg, _ in found if seg]
        if _in_order(cmd, PKILL_F) or any(_pkill_f(seg) for seg in segs):
            return "deny", "Fizzl rule: never `pkill -f`; kill a process by its PID (ps, then kill <pid>)."
        if _in_order(cmd, FORCE_PUSH) or any(_force_push(seg) for seg in segs):
            return "deny", "Fizzl rule: no force-push. On a rejected push, fetch and merge (git fetch origin <branch> && git merge --no-edit FETCH_HEAD), then push again."
        if any(_env_read(seg, files) for seg, files in found):
            return "deny", "Fizzl rule: .env files hold keys and are never read in a session (.env.example is fine)."
        if any(_gh_other_repo_write(seg) for seg in segs):
            return "deny", "Fizzl rule: never post or change anything in someone else's GitHub repo (comments, issues, reviews, merges); Frits posts there himself. Fizzl13's own repos are fine."
        if PAYING_WORKFLOW.search(cmd) and DISPATCH.search(cmd):
            return "ask", "This starts a workflow that pays real money (index-payment, spot-buy or buy-check). Only on Frits's own word: approve only if he asked for it now."
        if NPM_PUBLISH.search(cmd):
            return "ask", "npm publish only on Frits's 'Publiceer'."
        return None

    if not tool.startswith("mcp__"):
        return None
    if PAYING_TOOL.search(tool) or MONEY_TOOL.match(tool):
        return "deny", "Fizzl rule: Claude never pays. This tool pays or moves money."
    if tool == YOUTUBE_UPLOAD and (inp.get("privacy_status") not in YOUTUBE_HIDDEN or inp.get("publish_at")):
        return "deny", "Fizzl rule: a video goes on YouTube unlisted (or private) first, without a publish date. Frits makes it public himself."
    if tool in (YOUTUBE_UPLOAD, YOUTUBE_THUMBNAIL):
        return "ask", "This changes Frits's YouTube channel: approve only if he asked for this upload or thumbnail now."
    if POSTING_TOOL.match(tool):
        return "deny", "Fizzl rule: Claude never publishes or posts as Frits (TikTok, social, ads, comments, YouTube with any other tool). He posts himself."
    if PAID_TOOL.match(tool) or (tool.startswith("mcp__OpenSEO__") and not OPENSEO_READ.match(tool)):
        return "ask", "Paid service: only after a cost estimate and Frits's yes."
    if (tool.startswith("mcp__Zapier__") and not ZAPIER_READ.match(tool)) or KOPULA_WRITE.match(tool):
        return "ask", "This sends or posts as Frits: only when he approves this one."
    if tool.startswith("mcp__Render__") and not RENDER_READ.match(tool):
        return "deny", "Fizzl rule: Render is read-only for Claude (no env changes, deploys or new services). Frits does those himself."
    if RAILWAY_SETUP.match(tool):
        return "ask", "Railway set-up step (project, service, source, settings, domain or deploy): only when Frits approves this one."
    if tool.startswith("mcp__Railway__") and not RAILWAY_READ.match(tool):
        return "deny", "Fizzl rule: Railway is read-only for Claude (no deploys, variables, new or deleted services). Frits does those himself."
    if tool.startswith("mcp__Coinbase__") and not COINBASE_READ.match(tool):
        return "deny", "Fizzl rule: never trade, transfer or pay with the Coinbase tools."
    if SENTRY_CHANGE.match(tool):
        return "deny", "Fizzl rule: never resolve or change Sentry issues."
    if SENTRY_CREATE.match(tool):
        return "ask", "Creating something in Sentry: only when Frits asked for it."
    if tool == "mcp__github__actions_run_trigger":
        if inp.get("method") == "run_workflow" and PAYING_WORKFLOW.search(str(inp.get("workflow_id", ""))):
            return "ask", "This starts a workflow that pays real money (index-payment, spot-buy or buy-check). Only on Frits's own word: approve only if he asked for it now."
        return None
    if tool.startswith("mcp__Higgsfield__") and not HIGGSFIELD_READ.match(tool):
        return "ask", "Higgsfield generation costs credits: only after a cost estimate and Frits's yes."
    return None


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0
    inp = data.get("tool_input")
    try:
        out = decide(str(data.get("tool_name", "")), inp if isinstance(inp, dict) else {})
    except Exception:  # never through unread
        out = "ask", "The Fizzl guard can't read this command (too long, or too much inside itself). Split it, or let Frits read it."
    if out:
        decision, reason = out
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
