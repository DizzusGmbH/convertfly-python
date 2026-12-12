# convertfly

Official Python SDK for the [ConvertFly](https://convertfly.io) file conversion API. Only dependency: `requests`. Python 3.9+.

```bash
pip install convertfly
```

## Convert a file in one call

```python
from convertfly import ConvertFly

client = ConvertFly(api_key="cvfly_sk_...")
result = client.convert("report.md", to="pdf")
print(result["url"])  # temporary download URL, valid 24h
```

Get an API key from your [ConvertFly dashboard](https://convertfly.io/dashboard). Every account converts 10 files a day for free, through the API as on the website; beyond that, conversions use credits.

For a file that is already online, `convert_url()` skips the upload: ConvertFly fetches it.

```python
result = client.convert_url("https://example.com/photo.png", to="pdf")
```

## Build a job task by task

```python
job = client.jobs.create(tasks={
    "import-1": {"operation": "import/url", "url": "https://example.com/photo.png"},
    "convert-1": {"operation": "convert", "input": "import-1", "output_format": "pdf"},
    "export-1": {"operation": "export/url", "input": "convert-1"},
})
finished = client.jobs.wait(job["id"], timeout=120)
export = next(t for t in finished["tasks"] if t["operation"] == "export/url")
print(export["result"]["files"][0]["url"])
```

## Verify a webhook delivery

```python
from convertfly import verify_webhook

ok = verify_webhook(
    request.get_data(),                       # raw body, before JSON parsing
    request.headers["X-ConvertFly-Signature"],  # "v1=<hex>"
    request.headers["X-ConvertFly-Timestamp"],  # Unix seconds
    "whsec_...",
)
```

Errors raise `convertfly.ConvertFlyError` with `status`, `code` and `body` attributes.

MIT license.
