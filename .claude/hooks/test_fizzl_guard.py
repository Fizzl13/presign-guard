#!/usr/bin/env python3
"""Tests for fizzl-guard.py: run `python3 .claude/hooks/test_fizzl_guard.py`."""
import json
import os
import subprocess
import sys

HOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fizzl-guard.py")


def run(tool, inp):
    out = subprocess.run([sys.executable, "-I", HOOK], input=json.dumps({"tool_name": tool, "tool_input": inp}), capture_output=True, text=True, check=True).stdout.strip()
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else None


CASES = [
    # Keys: using the value is denied, mentioning the name is fine.
    ("Bash", {"command": "echo $SPOT_BUY_KEY"}, "deny"),
    ("Bash", {"command": "node pay.js --key ${BUY_WALLET_KEY}"}, "deny"),
    ("Bash", {"command": "printenv CONCORDIUM_ANCHOR_KEY"}, "deny"),
    ("Bash", {"command": "node -e 'console.log(process.env.WATCH_OWNER_KEY)'"}, "deny"),
    ("Bash", {"command": "python3 -c 'import os; print(os.environ[\"XLAYER_DEPLOY_KEY\"])'"}, "deny"),
    ("Bash", {"command": "env | grep EXAM_SIGNING_KEY"}, "deny"),
    ("Bash", {"command": "grep -rn BUY_WALLET_KEY docs/"}, None),
    ("Bash", {"command": "curl -H 'authorization: Bearer awk_live_4f9a8b7c6d5e4f3a2b1c' https://wallet.fizzl.eu/v1/pay"}, "deny"),
    # Paying workflows ask; others run.
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/x402-doctor/actions/workflows/index-payment.yml/dispatches --input p.json"}, "ask"),
    ("Bash", {"command": "gh workflow run spot-buy.yml -R Fizzl13/x402-doctor"}, "ask"),
    ("Bash", {"command": "gh api repos/Fizzl13/x402-doctor/actions/workflows/spot-buy.yml/runs"}, None),
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/concordium-next/actions/workflows/trust-anchor.yml/dispatches -f ref=main"}, None),
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/x402-examples/actions/workflows/outreach-draft.yml/dispatches --input p.json"}, None),
    ("Bash", {"command": "cd safe-fetch && npm publish --access public"}, "ask"),
    ("Bash", {"command": "npm test"}, None),
    # Processes by PID only; no force-push.
    ("Bash", {"command": "pkill -f 'node server.js'"}, "deny"),
    ("Bash", {"command": "pkill -9 -f http.server"}, "deny"),
    ("Bash", {"command": "pkill --full http.server"}, "deny"),
    ("Bash", {"command": "kill 4242"}, None),
    ("Bash", {"command": "pkill -x node"}, None),
    ("Bash", {"command": "git push --force origin main"}, "deny"),
    ("Bash", {"command": "git push -f origin claude/x"}, "deny"),
    ("Bash", {"command": "git -c push.negotiate=true push --force-with-lease -u origin claude/x"}, "deny"),
    ("Bash", {"command": "git push origin +claude/x"}, "deny"),
    ("Bash", {"command": "git -c push.negotiate=true push -q -u origin claude/x"}, None),
    ("Bash", {"command": "git push --follow-tags origin main"}, None),
    ("Bash", {"command": "git fetch -f origin && git push origin main"}, None),
    # MCP.
    ("mcp__Render__list_logs", {}, None),
    ("mcp__Render__get_metrics", {}, None),
    ("mcp__Render__update_environment_variables", {}, "deny"),
    ("mcp__Render__trigger_deploy", {}, "deny"),
    ("mcp__Render__create_web_service", {}, "deny"),
    ("mcp__Railway__list-projects", {}, None),
    ("mcp__Railway__get-logs", {"projectId": "p"}, None),
    ("mcp__Railway__describe-service", {}, None),
    ("mcp__Railway__accept-deploy", {}, "ask"),
    ("mcp__Railway__set-variables", {}, "deny"),
    ("mcp__Railway__list-variables", {}, "deny"),
    ("mcp__Railway__get-bucket-credentials", {}, "deny"),
    ("mcp__Railway__create-deployment", {}, "ask"),
    ("mcp__Railway__delete-service", {}, "deny"),
    ("mcp__Railway__redeploy", {}, "ask"),
    ("mcp__Railway__railway-agent", {}, "deny"),
    ("mcp__Railway__create-project", {}, "ask"),
    ("mcp__Railway__generate-domain", {}, "ask"),
    ("mcp__Railway__deploy-template", {}, "deny"),
    ("mcp__Railway__delete-domain", {}, "deny"),
    ("mcp__Coinbase__coinbase_balance", {}, None),
    ("mcp__Coinbase__coinbase_orders_create", {}, "deny"),
    ("mcp__Coinbase__coinbase_x402_pay", {}, "deny"),
    ("mcp__Coinbase__coinbase_transfer", {}, "deny"),
    ("mcp__AgentFuel__safe_buy", {}, "deny"),
    ("mcp__AgentFuel__rugcheck", {}, None),
    ("mcp__fizzl-wallet__pay_x402", {}, "deny"),
    ("mcp__Sentry__search_issues", {}, None),
    ("mcp__Sentry__update_issue", {}, "deny"),
    ("mcp__Sentry__create_uptime_monitor", {}, "ask"),
    ("mcp__github__actions_run_trigger", {"method": "run_workflow", "workflow_id": "index-payment.yml"}, "ask"),
    ("mcp__github__actions_run_trigger", {"method": "run_workflow", "workflow_id": "outreach-draft.yml"}, None),
    ("mcp__github__actions_run_trigger", {"method": "rerun_failed_jobs", "run_id": 1}, None),
    ("mcp__Higgsfield__balance", {}, None),
    ("mcp__Higgsfield__generate_video", {}, "ask"),
    ("mcp__x402_Doctor__x402_quick_check", {}, None),
    ("mcp__x402_Doctor__x402_payee_check", {}, None),
    ("mcp__x402_Doctor__x402_pay", {}, "deny"),
    ("mcp__x402_Doctor__x402_pay_now", {}, "deny"),
    ("Read", {"file_path": "/etc/hosts"}, None),
    # .env files hold keys: reading one is denied, an example file is fine.
    ("Bash", {"command": "cat .env"}, "deny"),
    ("Bash", {"command": "cat server/.env.production"}, "deny"),
    ("Bash", {"command": "grep KEY .env"}, "deny"),
    ("Bash", {"command": "source .env && node x.js"}, "deny"),
    ("Bash", {"command": "cat .env.example"}, None),
    ("Bash", {"command": "grep -rn dotenv src/"}, None),
    ("Bash", {"command": "ls -la .environment"}, None),
    # Writes to someone else's GitHub repo are denied; reading them, searching, and Fizzl13's own repos are fine.
    ("Bash", {"command": "gh api -X POST repos/x402-foundation/x402/issues/4767/comments -f body=hi"}, "deny"),
    ("Bash", {"command": "gh api repos/monid-ai/monid/issues/409/comments -f body=thanks"}, "deny"),
    ("Bash", {"command": "gh api --method PATCH repos/coinbase/x402/pulls/1 --input b.json"}, "deny"),
    ("Bash", {"command": "gh api repos/x402-foundation/x402/pulls/4767"}, None),
    ("Bash", {"command": "gh api -X GET search/code -f q='x402 repo:coinbase/x402'"}, None),
    ("Bash", {"command": "gh api -X GET repos/coinbase/x402/issues -f state=open"}, None),
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/x402-doctor/pulls --input pr.json"}, None),
    ("Bash", {"command": "gh api -X PUT repos/fizzl13/ichimoku-signal/pulls/389/merge -f merge_method=squash"}, None),
    # Money-moving wallet tools are denied; reading a wallet is fine.
    ("mcp__Fizzl_wallet__swap_tokens", {}, "deny"),
    ("mcp__Fizzl_wallet__wallet_status", {}, None),
    ("mcp__WalletConnect__send_transfer", {}, "deny"),
    ("mcp__WalletConnect__confirm_action", {}, "deny"),
    ("mcp__WalletConnect__swap_execute", {}, "deny"),
    ("mcp__WalletConnect__get_portfolio", {}, None),
    ("mcp__Monid_MCP__monid_topup", {}, "deny"),
    # Zapier's YouTube upload and thumbnail ask Frits each time; the upload only unlisted or private.
    ("mcp__Zapier__youtube_upload_video", {"title": "t", "privacy_status": "unlisted"}, "ask"),
    ("mcp__Zapier__youtube_upload_video", {"title": "t", "privacy_status": "private"}, "ask"),
    ("mcp__Zapier__youtube_update_video_thumbnail", {"video_id": "v"}, "ask"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": "unlisted", "publish_at": None}, "ask"),
    ("mcp__Zapier__youtube_upload_video", {}, "deny"),
    ("mcp__Zapier__youtube_upload_video", "public", "deny"),
    ("mcp__Zapier__youtube_upload_video_2", {"privacy_status": "unlisted"}, "deny"),
    ("mcp__Zapier__youtube_update_video_thumbnail_2", {}, "deny"),
    ("mcp__Zapier__execute_zapier_write_action", {"selected_api": "YouTubeV4CLIAPI", "params": {"privacy_status": "public"}}, "ask"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": None}, "deny"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": "public"}, "deny"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": "Public"}, "deny"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": ["unlisted"]}, "deny"),
    ("mcp__Zapier__youtube_upload_video", {"privacy_status": "private", "publish_at": "2026-12-25T10:00:00Z"}, "deny"),
    # Publishing or posting as Frits in any other way is denied.
    ("mcp__vidIQ__vidiq_video_upload", {"privacy_status": "unlisted"}, "deny"),
    ("mcp__vidIQ__vidiq_update_video", {}, "deny"),
    ("mcp__vidIQ__vidiq_update_video_thumbnail", {}, "deny"),
    ("mcp__vidIQ__vidiq_social_post_publish", {}, "deny"),
    ("mcp__vidIQ__vidiq_reply_to_comment", {}, "deny"),
    ("mcp__Higgsfield__tiktok_publish", {}, "deny"),
    ("mcp__Picsart_Media_Studio__picsart_social_publish", {}, "deny"),
    # Paid services ask; their free reads don't.
    ("mcp__Monid_MCP__monid_run", {}, "ask"),
    ("mcp__Monid_MCP__monid_discover", {}, None),
    ("mcp__Fal_MCP__run_model", {}, "ask"),
    ("mcp__Fal_MCP__get_pricing", {}, None),
    ("mcp__vidIQ__vidiq_generate_video", {}, "ask"),
    ("mcp__vidIQ__vidiq_balance", {}, None),
    ("mcp__OpenSEO__run_ai_visibility_check", {}, "ask"),
    ("mcp__OpenSEO__estimate_ai_visibility_cost", {}, None),
    # Sending through Zapier or posting on Kopula asks; Strato drafts and reads don't.
    ("mcp__Zapier__execute_zapier_write_action", {}, "ask"),
    ("mcp__Zapier__imap_by_zapier_create_draft_email", {}, None),
    ("mcp__Kopula__post_comment", {}, "ask"),
    ("mcp__Kopula__connect", {}, "ask"),
    ("mcp__Kopula__whats_new", {}, None),
    ("mcp__Kopula__company_details", {}, None),
    # Blind review of the first version: bypasses that must be denied now.
    ("Bash", {"command": "gh api repos/coinbase/x402/issues/1/comments --field=body=hi"}, "deny"),
    ("Bash", {"command": "gh api repos/coinbase/x402/issues/1/comments --raw-field=body=x"}, "deny"),
    ("Bash", {"command": "gh api repos/coinbase/x402/issues/1/comments -Fbody=hi"}, "deny"),
    ("Bash", {"command": "gh api repos/coinbase/x402/issues/1/comments --input=b.json"}, "deny"),
    ("Bash", {"command": "gh api -X GET repos/Fizzl13/x/pulls; gh api -X POST repos/coinbase/x402/issues/1/comments -f body=hi"}, "deny"),
    ("Bash", {"command": "gh api repos/coinbase/x402/issues/1/comments -f body='try gh api -X GET first'"}, "deny"),
    ("Bash", {"command": "gh api -X POST repos/{owner}/{repo}/issues/1/comments -f body=hi"}, "deny"),
    ("Bash", {"command": "gh api -X POST repos/$O/$R/issues/1/comments -f body=hi"}, "deny"),
    ("Bash", {"command": "gh api -X POST repos//coinbase/x402/issues/1/comments"}, "deny"),
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/../coinbase/x402/issues/1/comments"}, "deny"),
    ("Bash", {"command": "gh api --method=POST https://api.github.com/repos/coinbase/x402/issues/1/comments"}, "deny"),
    ("Bash", {"command": "gh api graphql -f query='mutation{addComment(input:{}){clientMutationId}}'"}, "deny"),
    ("Bash", {"command": "gh pr comment 1 -R coinbase/x402 -b hi"}, "deny"),
    ("Bash", {"command": "gh issue create -R x402-foundation/x402 -t t -b b"}, "deny"),
    ("Bash", {"command": "cat .env.production.local"}, "deny"),
    ("Bash", {"command": "cat .env.local.bak"}, "deny"),
    ("Bash", {"command": "set -a && . ./.env && set +a"}, "deny"),
    ("Bash", {"command": "python3 -c \"print(open('.env').read())\""}, "deny"),
    ("Bash", {"command": "node -e \"require('fs').readFileSync('.env','utf8')\""}, "deny"),
    ("Bash", {"command": "sort < .env"}, "deny"),
    ("Bash", {"command": "while read l; do echo $l; done < .env"}, "deny"),
    ("Bash", {"command": "git show HEAD:.env"}, "deny"),
    ("Bash", {"command": "dotenv -f .env run env"}, "deny"),
    ("Bash", {"command": "cat .env*"}, "deny"),
    ("Bash", {"command": "cat .env>x"}, "deny"),
    ("Bash", {"command": "docker run --env-file=.env app"}, "deny"),
    ("Read", {"file_path": "/home/user/x402-examples/.env"}, "deny"),
    ("Read", {"file_path": "/root/.env.production.local"}, "deny"),
    ("Read", {"file_path": "/home/user/x402-examples/.env.example"}, None),
    ("Read", {"file_path": "/home/user/ichimoku-signal/README.md"}, None),
    ("mcp__Zapier__google_calendar_add_attendee_s_to_event", {}, "ask"),
    ("mcp__Zapier__google_calendar_make_api_mutating_request", {}, "ask"),
    ("mcp__Zapier__run_workflow", {}, "ask"),
    ("mcp__Zapier__google_calendar_find_events", {}, None),
    ("mcp__Zapier__list_zapier_connections", {}, None),
    ("mcp__vidIQ__vidiq_compose_update", {}, "ask"),
    ("mcp__Higgsfield__update_project_publication", {}, "deny"),
    ("mcp__Higgsfield__tiktok_prepare_publish", {}, "deny"),
    ("mcp__Kopula__match_step", {}, "ask"),
    # ... and false positives that must stay allowed.
    ("Bash", {"command": "cp .env.example .env"}, None),
    ("Bash", {"command": "cp .env.template server/.env"}, None),
    ("Bash", {"command": "cat > .env <<EOF\nFOO=bar\nEOF"}, None),
    ("Bash", {"command": "grep -n .env .gitignore"}, None),
    ("Bash", {"command": "grep '.env' .gitignore"}, None),
    ("Bash", {"command": "sed -i 's/x/y/' README.md # see .env"}, None),
    ("Bash", {"command": "echo 'never commit .env'"}, None),
    ("Bash", {"command": "git commit -m 'ignore .env files'"}, None),
    ("Bash", {"command": "ls -la .env"}, None),
    ("Bash", {"command": "cat .envrc"}, None),
    ("Bash", {"command": "gh api -X POST repos/Fizzl13/x/dispatches -f ref=main && gh api repos/coinbase/x402/pulls/1"}, None),
    ("Bash", {"command": "gh pr view 4767 -R x402-foundation/x402"}, None),
    ("Bash", {"command": "gh api -X GET search/issues -f q='repo:coinbase/x402 is:open'"}, None),
    ("mcp__Higgsfield__tiktok_publish_status", {}, "ask"),  # a status read: not denied as posting (Higgsfield non-reads ask)
    ("mcp__Kopula__invite_link", {}, None),
    ("mcp__Kopula__opening_interest", {}, None),
]


def main():
    bad = 0
    for tool, inp, want in CASES:
        got = run(tool, inp)
        if got != want:
            bad += 1
            print(f"FAIL {tool} {inp}: want {want}, got {got}")
    print(f"{len(CASES) - bad}/{len(CASES)} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
