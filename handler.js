// Authenticate the original bytes before interpreting the signed payload.
import { Webhook } from "svix";
import { DatabaseSync as Database } from "node:sqlite";

export async function handle(request) {
  if (request.method !== "POST") return new Response(null, { status: 405 });
  const secret = process.env.CLERK_WEBHOOK_SECRET;
  if (!secret) return new Response(null, { status: 503 });
  const body = await request.text();
  let event;
  try {
    new Webhook(secret).verify(body, Object.fromEntries(request.headers));
    event = JSON.parse(body);
  } catch {
    return new Response(null, { status: 401 });
  }
  if (!event || typeof event !== "object")
    return new Response(null, { status: 400 });
  if (event.type !== "user.created") return new Response(null, { status: 204 });
  const id = event.data?.id;
  const value = "member";
  if (typeof id !== "string" || !id || typeof value !== "string" || !value)
    return new Response(null, { status: 400 });

  // The unique business key makes concurrent retries safe in a single write.
  const db = new Database(process.env.DB_PATH || "local.sqlite");
  let created;
  try {
    db.exec(
      "CREATE TABLE IF NOT EXISTS profiles (user_id TEXT PRIMARY KEY, role TEXT NOT NULL)",
    );
    created =
      db
        .prepare(
          "INSERT INTO profiles (user_id, role) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING",
        )
        .run(id, value).changes === 1;
  } finally {
    db.close();
  }
  return new Response(null, { status: created ? 201 : 200 });
}
