"""ConvertFly Python SDK.

Client for the ConvertFly v1 API (https://convertfly.io/api/v1).
Only dependency: requests.

Usage:
    from convertfly import ConvertFly

    client = ConvertFly(api_key="cvfly_sk_...")
    url = client.convert("report.md", to="pdf")["url"]
"""

from __future__ import annotations

import hashlib
import hmac
import math
import mimetypes
import os
import time
from typing import Any, Dict, List, Optional, Union

import requests

__all__ = [
    "ConvertFly",
    "ConvertFlyError",
    "JobsResource",
    "TasksResource",
    "sign_webhook",
    "verify_webhook",
]

__version__ = "0.1.0"

DEFAULT_BASE_URL = "https://convertfly.io/api/v1"
DEFAULT_TIMEOUT = 300.0  # seconds, for wait/convert
REQUEST_TIMEOUT = 65.0   # seconds, per HTTP request (the wait endpoint blocks ~28s)


class ConvertFlyError(Exception):
    """Error raised for API failures and client-side problems.

    Attributes:
        status: HTTP status code (0 for client-side errors).
        code: Machine-readable error code when the API provides one.
        body: Raw response body.
    """

    def __init__(self, message: str, status: int = 0, code: Optional[str] = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body


def _to_error(status: int, body: Any) -> ConvertFlyError:
    # The API uses two error shapes:
    #   { "code": ..., "message": ... }   (most endpoints)
    #   { "error": "message" }            (auth layer, webhooks endpoints)
    # plus the documented { "error": { "code", "message" } } envelope.
    message = "HTTP %d" % status
    code = None
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, str):
            message = err
        elif isinstance(err, dict):
            message = err.get("message", message)
            code = err.get("code")
        elif isinstance(body.get("message"), str):
            message = body["message"]
            code = body.get("code")
    return ConvertFlyError(message, status=status, code=code, body=body)


# ---------------------------------------------------------------------------
# Webhook signatures
# ---------------------------------------------------------------------------

def sign_webhook(body: Union[str, bytes], secret: str, timestamp: int) -> str:
    """Compute a ConvertFly webhook signature.

    Format: "v1=" + hex(HMAC-SHA256(secret, f"{timestamp}.{body}")).
    """
    raw = body.decode("utf-8") if isinstance(body, bytes) else body
    signed_content = ("%d.%s" % (timestamp, raw)).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return "v1=%s" % digest


def verify_webhook(
    body: Union[str, bytes],
    signature: str,
    timestamp: Union[int, str],
    secret: str,
    tolerance_seconds: float = 300,
) -> bool:
    """Verify a webhook delivery.

    Args:
        body: Raw request body (exact bytes as received, before JSON parsing).
        signature: X-ConvertFly-Signature header value (format "v1=<hex>").
        timestamp: X-ConvertFly-Timestamp header value (Unix seconds).
        secret: The webhook signing secret ("whsec_...").
        tolerance_seconds: Maximum allowed clock skew (default 300 = 5 minutes).
            Pass float("inf") to disable the freshness check.
    """
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False

    if math.isfinite(tolerance_seconds):
        now = int(time.time())
        if abs(now - ts) > tolerance_seconds:
            return False

    expected = sign_webhook(body, secret, ts)
    if not isinstance(signature, str):
        return False
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

class JobsResource:
    def __init__(self, client: "ConvertFly"):
        self._client = client

    def create(
        self,
        tasks: Union[Dict[str, Dict[str, Any]], List[Dict[str, Any]]],
        tag: Optional[str] = None,
        webhook_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """POST /jobs. `tasks` is a name->task mapping or a list of tasks."""
        body: Dict[str, Any] = {"tasks": tasks}
        if tag is not None:
            body["tag"] = tag
        if webhook_url is not None:
            body["webhook_url"] = webhook_url
        return self._client.request("POST", "/jobs", json=body)

    def get(self, job_id: str) -> Dict[str, Any]:
        """GET /jobs/{id}."""
        return self._client.request("GET", "/jobs/%s" % job_id)

    def list(
        self,
        tag: Optional[str] = None,
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """GET /jobs."""
        params = {"page": page, "per_page": per_page}
        if tag is not None:
            params["tag"] = tag
        if status is not None:
            params["status"] = status
        return self._client.request("GET", "/jobs", params=params)

    def delete(self, job_id: str) -> None:
        """DELETE /jobs/{id}."""
        self._client.request("DELETE", "/jobs/%s" % job_id)

    def wait(
        self,
        job_id: str,
        timeout: float = DEFAULT_TIMEOUT,
        poll_interval: float = 1.0,
    ) -> Dict[str, Any]:
        """Wait until a job reaches a terminal state (finished or error).

        Uses the server-side long-polling endpoint GET /jobs/{id}/wait
        (each call blocks up to ~28s) and retries until `timeout` seconds.
        """
        deadline = time.monotonic() + timeout
        while True:
            status, data = self._client.request_raw("GET", "/jobs/%s/wait" % job_id)
            if status == 200:
                return data
            # 202: still processing after the server-side wait window
            if time.monotonic() >= deadline:
                last = data.get("status") if isinstance(data, dict) else "unknown"
                raise ConvertFlyError(
                    "Timed out after %ss waiting for job %s (last status: %s)"
                    % (timeout, job_id, last),
                    code="WAIT_TIMEOUT",
                    body=data,
                )
            time.sleep(poll_interval)


class TasksResource:
    def __init__(self, client: "ConvertFly"):
        self._client = client

    def get(self, task_id: str) -> Dict[str, Any]:
        """GET /tasks/{id}."""
        return self._client.request("GET", "/tasks/%s" % task_id)

    def list(
        self,
        job_id: Optional[str] = None,
        status: Optional[str] = None,
        operation: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """GET /tasks."""
        params: Dict[str, Any] = {"page": page, "per_page": per_page}
        if job_id is not None:
            params["job_id"] = job_id
        if status is not None:
            params["status"] = status
        if operation is not None:
            params["operation"] = operation
        return self._client.request("GET", "/tasks", params=params)

    def cancel(self, task_id: str) -> Dict[str, Any]:
        """POST /tasks/{id}/cancel."""
        return self._client.request("POST", "/tasks/%s/cancel" % task_id)

    def retry(self, task_id: str) -> Dict[str, Any]:
        """POST /tasks/{id}/retry."""
        return self._client.request("POST", "/tasks/%s/retry" % task_id)

    def confirm_upload(
        self, task_id: str, s3_key: str, filename: str, mime_type: str, file_size: int
    ) -> Dict[str, Any]:
        """POST /tasks/{id}/upload-confirm."""
        return self._client.request(
            "POST",
            "/tasks/%s/upload-confirm" % task_id,
            json={
                "s3_key": s3_key,
                "filename": filename,
                "mime_type": mime_type,
                "file_size": file_size,
            },
        )


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class ConvertFly:
    """ConvertFly API client.

    Args:
        api_key: Your API key ("cvfly_sk_...").
        base_url: Override the API base URL.
        session: Optional preconfigured requests.Session.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        session: Optional[requests.Session] = None,
    ):
        if not api_key:
            raise ConvertFlyError('Missing api_key. Pass ConvertFly(api_key="cvfly_sk_...")')
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self._session = session or requests.Session()
        self.jobs = JobsResource(self)
        self.tasks = TasksResource(self)

    # -- Low-level HTTP ------------------------------------------------------

    def request_raw(
        self,
        method: str,
        path: str,
        json: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ):
        url = self.base_url + path
        headers = {
            "Authorization": "Bearer %s" % self.api_key,
            "Accept": "application/json",
        }
        res = self._session.request(
            method, url, json=json, params=params, headers=headers, timeout=REQUEST_TIMEOUT
        )
        data: Any = None
        if res.status_code != 204 and res.content:
            try:
                data = res.json()
            except ValueError:
                data = res.text

        if res.status_code >= 400:
            raise _to_error(res.status_code, data)
        return res.status_code, data

    def request(
        self,
        method: str,
        path: str,
        json: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Any:
        _, data = self.request_raw(method, path, json=json, params=params)
        return data

    # -- High-level helpers --------------------------------------------------

    def operations(self) -> Dict[str, Any]:
        """GET /operations (public)."""
        return self.request("GET", "/operations")

    def convert(
        self,
        path: Union[str, bytes, "os.PathLike[str]"],
        to: str,
        options: Optional[Dict[str, Any]] = None,
        filename: Optional[str] = None,
        input_format: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Dict[str, Any]:
        """Convert a local file and return the output download URL.

        Creates an import/upload + convert + export/url job, uploads the file
        to the presigned URL, confirms the upload, waits for the job to finish
        and returns {"url", "filename", "size", "job"}.

        Args:
            path: Path to the input file, or raw bytes (then `filename` is required).
            to: Target format, e.g. "pdf".
            options: Extra convert task options (quality, density, ...).
            filename: Override the filename (required for bytes input).
            input_format: Source format; derived from the filename when omitted.
            timeout: Maximum seconds to wait for the conversion.
        """
        if not to:
            raise ConvertFlyError('Missing "to" argument (target format, e.g. to="pdf")')

        # ---- Read the input --------------------------------------------
        if isinstance(path, bytes):
            if not filename:
                raise ConvertFlyError('The "filename" argument is required for bytes input')
            data = path
        else:
            with open(path, "rb") as fh:
                data = fh.read()
            filename = filename or os.path.basename(os.fspath(path))

        ext = os.path.splitext(filename)[1].lstrip(".").lower()
        src_format = input_format or (ext or None)

        # ---- Create the job --------------------------------------------
        convert_task: Dict[str, Any] = {
            "operation": "convert",
            "input": "import-1",
            "output_format": to,
        }
        if src_format:
            convert_task["input_format"] = src_format
        if options:
            convert_task["options"] = options

        job = self.jobs.create(
            tasks={
                "import-1": {"operation": "import/upload", "filename": filename},
                "convert-1": convert_task,
                "export-1": {"operation": "export/url", "input": "convert-1"},
            }
        )

        # ---- Upload to the presigned URL -------------------------------
        import_task = next(
            (t for t in job.get("tasks", []) if t.get("operation") == "import/upload"), None
        )
        upload = (import_task or {}).get("result", {}) or {}
        upload = upload.get("upload") or {}
        if not import_task or not upload.get("url") or not upload.get("s3_key"):
            raise ConvertFlyError(
                "Job created but no presigned upload URL was returned by the import/upload task",
                code="NO_UPLOAD_URL",
                body=job,
            )
        max_size = upload.get("max_size")
        if max_size and len(data) > max_size:
            raise ConvertFlyError(
                "File is %d bytes but the plan limit is %d bytes" % (len(data), max_size),
                code="FILE_TOO_LARGE",
            )

        put_res = self._session.put(
            upload["url"],
            data=data,
            headers={"Content-Type": "application/octet-stream"},
            timeout=REQUEST_TIMEOUT,
        )
        if put_res.status_code >= 400:
            raise ConvertFlyError(
                "Upload to presigned URL failed with HTTP %d" % put_res.status_code,
                status=put_res.status_code,
                code="UPLOAD_FAILED",
            )

        # ---- Confirm the upload ----------------------------------------
        mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        self.tasks.confirm_upload(
            import_task["id"],
            s3_key=upload["s3_key"],
            filename=filename,
            mime_type=mime_type,
            file_size=len(data),
        )

        return self._wait_for_output(job["id"], timeout)

    def convert_url(
        self,
        url: str,
        to: str,
        options: Optional[Dict[str, Any]] = None,
        filename: Optional[str] = None,
        input_format: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Dict[str, Any]:
        """Convert a file that is already online and return the output download URL.

        Creates an import/url + convert + export/url job: nothing is uploaded
        from this machine, ConvertFly fetches the file itself.
        """
        if not to:
            raise ConvertFlyError('Missing "to" argument (target format, e.g. to="pdf")')
        import_task: Dict[str, Any] = {"operation": "import/url", "url": url}
        if filename:
            import_task["filename"] = filename
        convert_task: Dict[str, Any] = {"operation": "convert", "input": "import-1", "output_format": to}
        if input_format:
            convert_task["input_format"] = input_format
        if options:
            convert_task["options"] = options
        job = self.jobs.create(
            {
                "import-1": import_task,
                "convert-1": convert_task,
                "export-1": {"operation": "export/url", "input": "convert-1"},
            }
        )
        return self._wait_for_output(job["id"], timeout)

    def _wait_for_output(self, job_id: str, timeout: float) -> Dict[str, Any]:
        """Wait for a job and return its first exported file."""
        finished = self.jobs.wait(job_id, timeout=timeout)

        if finished.get("status") == "error":
            failed = next(
                (t for t in finished.get("tasks", []) if t.get("status") == "error"), None
            )
            raise ConvertFlyError(
                "Conversion failed: %s"
                % ((failed or {}).get("error") or (failed or {}).get("message") or "unknown error"),
                code=(failed or {}).get("code") or "JOB_FAILED",
                body=finished,
            )

        export_task = next(
            (t for t in finished.get("tasks", []) if t.get("operation") == "export/url"), None
        )
        files = ((export_task or {}).get("result") or {}).get("files") or []
        if not files or not files[0].get("url"):
            raise ConvertFlyError(
                "Job finished but no export URL was produced", code="NO_OUTPUT", body=finished
            )

        f = files[0]
        return {
            "url": f["url"],
            "filename": f.get("filename"),
            "size": f.get("size"),
            "job": finished,
        }

    # -- Webhooks ------------------------------------------------------------

    @staticmethod
    def verify_webhook(
        body: Union[str, bytes],
        signature: str,
        timestamp: Union[int, str],
        secret: str,
        tolerance_seconds: float = 300,
    ) -> bool:
        """Verify a webhook delivery signature. See convertfly.verify_webhook."""
        return verify_webhook(body, signature, timestamp, secret, tolerance_seconds)
