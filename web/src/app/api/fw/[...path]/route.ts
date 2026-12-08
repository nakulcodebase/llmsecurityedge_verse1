import { NextRequest, NextResponse } from "next/server";

const UPSTREAM =
  process.env.FIREWALL_INTERNAL_URL ||
  process.env.NEXT_PUBLIC_FIREWALL_URL ||
  "http://127.0.0.1:8080";

async function proxy(req: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const { path } = await params;
  const targetPath = path.join("/");
  // Restrict proxy to documented API paths
  if (!targetPath.startsWith("api/v1/")) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  const url = `${UPSTREAM.replace(/\/$/, "")}/${targetPath}${req.nextUrl.search}`;
  const headers = new Headers();
  const contentType = req.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const csrf = req.headers.get("x-csrf-token");
  if (csrf) headers.set("x-csrf-token", csrf);
  const cookie = req.headers.get("cookie");
  if (cookie) headers.set("cookie", cookie);

  const init: RequestInit = {
    method: req.method,
    headers,
    cache: "no-store",
  };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = await req.text();
  }

  try {
    const resp = await fetch(url, init);
    const text = await resp.text();
    const out = new NextResponse(text, {
      status: resp.status,
      headers: { "content-type": resp.headers.get("content-type") || "application/json" },
    });
    const setCookie = resp.headers.get("set-cookie");
    if (setCookie) {
      out.headers.set("set-cookie", setCookie);
    }
    return out;
  } catch {
    return NextResponse.json({ error: "firewall backend unreachable" }, { status: 502 });
  }
}

export const GET = proxy;
export const POST = proxy;
