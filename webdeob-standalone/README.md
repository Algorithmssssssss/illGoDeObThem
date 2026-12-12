# WebDeOb

Extract this archive, open a terminal in the extracted `WebDeOb` folder,
and run:

```sh
docker compose up --build -d
```

Open [WebDeOb](http://localhost:8080). Docker Compose builds one service
and stores captures in the `captures` named volume. If port 8080 is in use,
stop the conflicting service or set `WEBDEOB_PORT` before starting. Runtime
recording works on the default port. To stop WebDeOb, run `docker compose down`.

## Internal apps

For internal apps, copy `.env.example` to `.env` beside `compose.yaml`.
Set the private CIDRs allocated to your developer apps once:

```dotenv
WEBDEOB_INTERNAL_NETWORKS=10.24.0.0/16,192.168.30.0/24
```

Replace those examples with your team's subnets. DNS names and ports in the
approved subnets work without per-host entries. For a narrower scope or a
host outside those subnets, `WEBDEOB_INTERNAL_HOSTS` still accepts exact DNS
names or `hostname:port` entries.

Run `docker compose up -d --build` after editing the file. Docker must be
able to resolve and reach those DNS names. If Docker uses different DNS,
configure the company resolver under Compose `dns` or map individual names
with `extra_hosts` on the `webdeob` service. Chrome needs its own access to
the same URL for runtime recording. HTTPS requires certificates trusted by
Docker for source capture and by Chrome for runtime capture.

In subnet mode, every DNS result must fall inside an approved RFC1918 or
IPv6 ULA network. Private IP literals, loopback, link-local addresses, and
redirects to another origin remain blocked. Use only subnets assigned to
your team's apps. Public URL support works with empty allowlists.

## Source coverage

With the Chrome recorder loaded, use **Capture Browser Sources** to save
the page and its browser-loaded scripts, styles, fonts, images, and other
static assets. This includes third-party static assets already loaded by
Chrome. Source-map originals are included when source content is available
from an inline, loaded, or explicitly linked same-origin map. Click **Source
files → Download source ZIP** to export the files and manifest.

For a click-through session, choose **Start recording**, use the app in the
opened tab, then return to WebDeOb and choose **Stop recording**. This captures
later sources and requests through same-origin navigation. Recording stops
after 10 minutes, when the app tab closes, or when it leaves the starting
origin. Return to the original dashboard tab to save the results.

The source archive omits API bodies, cross-origin documents, unfinished
streams, and resources that exceed capture limits or that Chrome cannot
provide. Reload the recorder after updating it.

## Runtime requests

Load the included `webdeob-recorder` folder once in Chrome. Open
`chrome://extensions`, enable **Developer mode**, and choose **Load unpacked**.
Refresh the dashboard and enter the URL of a site you are authorized to
review. Choose an initial-load capture or start an interactive session to
record later API requests. You can also import a sanitized HAR from
**Runtime Requests**.

Click a request URL to inspect metadata and masked JSON previews. Previews
show the body structure. String and numeric values and sensitive fields are
masked before storage. Preview size and count are limited. Take a fresh
recording after loading or updating the extension to collect previews.


## MCP reports

The optional stdio MCP server reads saved captures from the dashboard. Start
WebDeOb, then build the MCP image once.

```sh
docker compose --profile mcp build mcp
```

Configure your MCP client with command `docker` and these arguments. Replace
the Compose path with the absolute path to this extracted folder.

```json
{
  "mcpServers": {
    "webdeob": {
      "command": "docker",
      "args": ["compose", "-f", "/absolute/path/WebDeOb/compose.yaml", "run", "--rm", "-T", "mcp"]
    }
  }
}
```

Ask your agent to list captures with `list_webdeob_captures` and summarize the
selected capture with `get_webdeob_report`. The latter supports overview,
static, runtime, and environment sections. It reads saved evidence and does
not browse or call the target site. Use the dashboard to create captures.
