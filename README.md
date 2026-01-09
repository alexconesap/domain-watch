# Domain Availability Watcher (domain-watch)

A simple command-line tool to check if a domain (or a list of domains) is available for registration.

## Why I made this

Every time "the best idea ever" pops into my head, I also come up with what I think is the most brilliant domain name for it. Then I spend way too much time manually checking if it's available, trying variations, checking different TLDs... it's a rabbit hole.

So I wrote this script to save myself (and hopefully you) some time. It's not the most performant tool out there, but I documented everything thoroughly so it's easy to understand and modify. Sharing it here for educational purposes — feel free to learn from it, improve it, or just use it as-is.

## Install

You'll need Python 3.7+. Optionally install `python-whois` for faster lookups:

```bash
pip install python-whois
```

If you skip this, the tool falls back to the system `whois` command (which works fine, just slightly slower).

## Basic usage

Check a single domain:

```bash
python3 domain_watch.py -d example.com
```

Output:

```text
example.com taken
```

Check multiple domains at once:

```bash
python3 domain_watch.py -d "coolstartup.com,myproject.io,someidea.net"
```

## Options

```shell
-d, --domain     Domain(s) to check, comma-separated
-t, --interval   Keep checking every N minutes (otherwise runs once and exits)
-o, --output     Log results to a file
-v, --verbose    Show full whois response
--json           Output as JSON (for scripting)
--use-cli        Force using system whois instead of python-whois
--timeout        Whois timeout in seconds (default: 15)
```

## Examples

### Get JSON output

```bash
python3 domain_watch.py -d example.com --json
```

```json
{"domain": "example.com", "status": "taken", "available": false, "method": "cli", "timestamp": "2024-01-15T10:30:00", "raw": null}
```

### Check every 5 minutes until you hit Ctrl+C

```bash
python3 domain_watch.py -d mydreamproject.com -t 5
```

### Check every 30 seconds

```bash
python3 domain_watch.py -d mydreamproject.com -t 0.5
```

### Log results to a file while monitoring

```bash
python3 domain_watch.py -d mydreamproject.com -t 10 -o ~/domain-checks.log
```

### See full whois output

```bash
python3 domain_watch.py -d example.com -v
```

---

## Piping and scripting

The tool outputs tab-separated values by default, which plays nice with standard unix tools.

### Filter only available domains

```bash
python3 domain_watch.py -d "idea1.com,idea2.com,idea3.com" | grep available
```

### Extract just the status with awk

```bash
python3 domain_watch.py -d example.com | awk '{print $2}'
```

### Use jq with JSON output

```bash
python3 domain_watch.py -d example.com --json | jq '.available'
```

---

## Monitor and alert when available

Here's a practical example: monitor a domain and send yourself an email when it becomes available, then stop.

### Using a simple shell loop

```bash
#!/bin/bash
DOMAIN="mydreamstartup.com"

while true; do
    status=$(python3 domain_watch.py -d "$DOMAIN" | awk '{print $2}')

    if [ "$status" = "available" ]; then
        echo "$DOMAIN is available! Go register it!" | mail -s "Domain Alert" you@email.com
        echo "Domain is available! Email sent."
        exit 0
    fi

    echo "$(date): Still taken, checking again in 5 minutes..."
    sleep 300
done
```

### One-liner version (prints message and exits)

```bash
while [ "$(python3 domain_watch.py -d mydomain.com | awk '{print $2}')" != "available" ]; do sleep 300; done && echo "IT'S AVAILABLE!"
```

### With desktop notification on macOS

```bash
while [ "$(python3 domain_watch.py -d mydomain.com | awk '{print $2}')" != "available" ]; do sleep 300; done && osascript -e 'display notification "Domain is available!" with title "domain_watch"'
```

### Send to Slack webhook

```bash
#!/bin/bash
DOMAIN="mydreamstartup.com"
WEBHOOK_URL="https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

while true; do
    result=$(python3 domain_watch.py -d "$DOMAIN" --json)
    available=$(echo "$result" | jq -r '.available')

    if [ "$available" = "true" ]; then
        curl -X POST -H 'Content-type: application/json' \
            --data "{\"text\":\"$DOMAIN is now available!\"}" \
            "$WEBHOOK_URL"
        exit 0
    fi

    sleep 300
done
```

---

## Cron setup

If you'd rather not keep a terminal open, use cron to check periodically.

### Check every hour and log results

```bash
crontab -e
```

Add this line:

```
0 * * * * /usr/bin/python3 /path/to/domain_watch.py -d "mydomain.com" -o /var/log/domain-watch.log
```

### Check every 15 minutes, email if available

Create a script `check_and_alert.sh`:

```bash
#!/bin/bash
DOMAIN="mydreamstartup.com"
EMAIL="you@email.com"

status=$(python3 /path/to/domain_watch.py -d "$DOMAIN" | awk '{print $2}')

if [ "$status" = "available" ]; then
    echo "$DOMAIN is available for registration!" | mail -s "Domain Available: $DOMAIN" "$EMAIL"
fi
```

Then add to cron:

```cron
*/15 * * * * /path/to/check_and_alert.sh
```

### Multiple domains, daily summary

```bash
#!/bin/bash
# daily_domain_check.sh

DOMAINS="idea1.com,idea2.com,backup-name.io"
python3 /path/to/domain_watch.py -d "$DOMAINS" --json | jq '.[] | select(.available == true) | .domain'
```

Cron entry (runs at 9am):

```cron
0 9 * * * /path/to/daily_domain_check.sh | mail -s "Available Domains Report" you@email.com
```

---

## Tips

- The `--json` flag is your friend for scripting — way easier to parse than text output
- If you're getting weird results, try `--use-cli` to bypass python-whois
- Some TLDs have aggressive rate limiting — don't hammer them with requests every few seconds
- The tool returns "unknown" if it genuinely can't tell (network issues, weird TLD responses, etc.)

## License

Do whatever you want with it, but let me know about it! :)
