"""Exercise the managed capture API from in-process tests."""

import asyncio


async def issue_job_session(test_case, client):
    response = await client.post("/jobs/session")
    test_case.assertEqual(response.status_code, 200, response.text)
    return {"Authorization": f"Bearer {response.json()['token']}"}


async def submit_capture(client, headers, capture, *, filename="flows.csv"):
    return await client.post(
        "/jobs", params={"filename": filename}, content=capture,
        headers={**headers, "Content-Type": "application/octet-stream"},
    )


async def wait_for_job(test_case, client, headers, job_id, *, state="completed"):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 5
    while True:
        response = await client.get(f"/jobs/{job_id}", headers=headers)
        test_case.assertEqual(response.status_code, 200, response.text)
        job = response.json()
        if job["state"] == state:
            return job
        if job["state"] in {"completed", "failed", "canceled"} or loop.time() >= deadline:
            test_case.fail(f"Expected job state {state}, got {job}")
        await asyncio.sleep(0.01)


async def analyze_capture(test_case, client, headers, capture, *, filename="flows.csv"):
    response = await submit_capture(client, headers, capture, filename=filename)
    test_case.assertEqual(response.status_code, 202, response.text)
    job = await wait_for_job(test_case, client, headers, response.json()["id"])
    return job["result"]
