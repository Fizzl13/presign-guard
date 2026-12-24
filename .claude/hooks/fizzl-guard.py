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

Rules from fizzl-brain (CLAUDE.md, rules.md). Tested by .claude/hooks/test_fizzl_guard.py.
"""
import json
import re
import shlex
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
PKILL_F = re.compile(r"\bpkill\b[^;&|\n]*\s(-[A-Za-z]*f[A-Za-z]*|--full)\b")
# Pushed history is never rewritten: no --force, --force-with-lease, -f (alone or in a cluster) or +refspec.
FORCE_PUSH = re.compile(r"\bgit\b[^;&|\n]*\bpush\b[^;&|\n]*(\s--force(-with-lease|-if-includes)?\b|\s-[A-Za-z]*f[A-Za-z]*\b|\s\+\S)")

# Workflows that spend real money from the spot-buy wallet: only on Frits's word ("Index", "Doe testkopen").
PAYING_WORKFLOW = re.compile(r"\b(index-payment|spot-buy|buy-check)\.ya?ml\b")
DISPATCH = re.compile(r"(/dispatches\b|workflow\s+run\b|run_workflow)")
NPM_PUBLISH = re.compile(r"\bnpm\s+publish\b")
# .env files hold keys. The command is split into its separate commands and words (shlex), so a key file is found
# whatever reads it (cat, a dot-source, python -c "open('.env')", sort < .env, git show REV:.env ...), while
# .env.example / .sample / .template / .dist, writing one (cp .env.example .env, cat > .env), a grep pattern and plain
# text (echo, a commit message, gh) are fine.
ENV_NAME = re.compile(r"^\.env(?:[.*?\[][^/]*)?$")
ENV_SAFE = re.compile(r"\.(example|sample|template|dist)$")
ENV_IN_TEXT = re.compile(r"(?:^|[\s/'\"=:(<])(\.env(?:\.[\w.*-]+)?)(?=$|[\s'\";|&)>*,])")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n\s*\2\s*(?=\n|$)", re.S)
NO_READ = {"echo", "printf", "ls", "stat", "test", "[", "[[", "rm", "chmod", "chown", "file", "realpath", "basename",
           "dirname", "wc", "gh", "touch", "mkdir"}
WRITE_DEST = {"cp", "mv", "install", "ln"}
PATTERN_FIRST = {"grep", "egrep", "fgrep", "rg"}
GIT_READS = {"show", "cat-file", "blame", "grep", "diff", "log"}
GH_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
GH_READ_PORCELAIN = {"view", "list", "status", "diff", "checks"}


def _env_file(word):
    base = word.rstrip("/").split("/")[-1].split(":")[-1]
    return bool(ENV_NAME.match(base)) and not ENV_SAFE.search(base)


def _env_text(word):
    return any(not ENV_SAFE.search(m.group(1)) for m in ENV_IN_TEXT.finditer(word))


def _segments(cmd):
    """The separate commands of a shell line as lists of words, or None when it can't be split."""
    cmd = HEREDOC.sub("<<HEREDOC", cmd)
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        lex.commenters = ""
        words = list(lex)
    except ValueError:
        return None
    segs, cur, comment = [], [], False
    for w in words:
        if w and set(w) <= set(";&|()"):
            if cur:
                segs.append(cur)
            cur, comment = [], False
        elif comment or w.startswith("#"):
            comment = True  # a shell comment: newlines aren't kept, so it runs to the next separator
        else:
            cur.append(w)
    if cur:
        segs.append(cur)
    return segs


def _env_read(seg):
    while seg and re.match(r"^\w+=", seg[0]):  # FOO=bar cmd
        seg = seg[1:]
    if not seg:
        return False
    cmd0 = seg[0].split("/")[-1]
    if cmd0 in NO_READ:
        return False
    if cmd0 == "git":
        sub = next((w for w in seg[1:] if not w.startswith("-")), "")
        if sub not in GIT_READS:
            return False
    skip = {0} if cmd0 != "." else set()
    for i, w in enumerate(seg):
        if w in (">", ">>") and i + 1 < len(seg):
            skip.add(i + 1)
    args = [i for i in range(1, len(seg)) if not seg[i].startswith("-") and seg[i] not in ("<", ">", ">>") and i not in skip]
    if cmd0 in WRITE_DEST and args:
        skip.add(args[-1])
    if cmd0 in PATTERN_FIRST and args:
        skip.add(args[0])
    for i, w in enumerate(seg):
        if i in skip or w in ("<", ">", ">>", "<<"):
            continue
        if _env_file(w) or _env_text(w):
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
        cmd = str(inp.get("command", ""))
        if SECRET_USE.search(cmd):
            return "deny", "Fizzl rule: wallet, agent and service keys are never read or used in a session (Frits sets them himself)."
        if AGENT_KEY.search(cmd):
            return "deny", "Fizzl rule: an agent key (awk_...) is never pasted or used in a session."
        if PKILL_F.search(cmd):
            return "deny", "Fizzl rule: never `pkill -f`; kill a process by its PID (ps, then kill <pid>)."
        if FORCE_PUSH.search(cmd):
            return "deny", "Fizzl rule: no force-push. On a rejected push, fetch and merge (git fetch origin <branch> && git merge --no-edit FETCH_HEAD), then push again."
        segs = _segments(cmd)
        if segs is None:  # unbalanced quotes: judge the whole line as one command
            segs = [cmd.split()]
        if any(_env_read(seg) for seg in segs):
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
    out = decide(str(data.get("tool_name", "")), inp if isinstance(inp, dict) else {})
    if out:
        decision, reason = out
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
