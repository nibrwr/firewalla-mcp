export async function boundedJson(response: Response, cap: number): Promise<unknown> {
  if (!response.ok || !response.body || Number(response.headers.get("content-length")) > cap) {
    await response.body?.cancel();
    throw Error("unavailable");
  }
  const reader = response.body.getReader();
  const parts: Buffer[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > cap) throw Error("oversize");
      parts.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel();
  }
  return JSON.parse(Buffer.concat(parts).toString("utf8"));
}

// node-firewalla 1.3.1 owns its login assertion. Restrict its HTTP dependency
// to that one request rather than copying application credentials into source.
export default async function loginFetch(url: string, options: RequestInit) {
  if (url !== "https://firewalla.encipher.io/app/api/v2/login/eptoken" || options.method !== "POST")
    throw Error("denied");
  const response = await fetch(url, {
    ...options,
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  return { json: () => boundedJson(response, 512 * 1024) };
}
