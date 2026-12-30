# Telegram

1. Message **@BotFather**, send `/newbot`, and choose a name. Use a bot nothing else uses: two programs can't share one.
2. Save its token under **Settings → Connections → Telegram bot**.
3. Under **Settings → Telegram**, choose **Get a pairing code** and send it to your bot in a private chat.
4. Back in the app, check the numeric ID and choose **That's me**.

Only that person in that private chat can use it. Groups and everyone else are ignored without an answer.

Ask in plain words, such as "What broke overnight?", "Is photos running my latest passing build?" or "Deploy github.com/example/app and tell me when it's healthy". Or use commands:

| Command | Does |
| --- | --- |
| `/status` | What needs you |
| `/why` | The evidence behind the newest problem |
| `/deploy ADDRESS` | Makes a plan from a repository or image |
| `/approve` | Approves the plan shown |
| `/rollback NAME` | Plans a return to the previous version |
| `/pause`, `/resume` | Stops or resumes all automation |

You can also hand it jobs: "phase out the old wiki", "slowly turn stuff off on arcane, one a day", "every Friday ask me to check the UPS". It asks you when it needs a decision, and you tap a button or answer in words. [More](deploying.md#ongoing-jobs)

Higher-risk plans always need the app, where you confirm it's you. A deployment is one message that updates as it runs. Unpair under **Settings → Telegram**.
