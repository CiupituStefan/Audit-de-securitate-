import Link from "next/link";

// Fallback for paths outside any locale segment (the proxy normally redirects to /ro).
export default function RootNotFound() {
  return (
    <html lang="ro">
      <body style={{ fontFamily: "system-ui", padding: "4rem", textAlign: "center" }}>
        <h1>404</h1>
        <p>
          <Link href="/ro">CYBERAUDIT PRO</Link>
        </p>
      </body>
    </html>
  );
}
