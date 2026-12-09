// The real root layout (with <html lang>) lives in app/[locale]/layout.tsx so the
// document language always matches the active locale.
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return children;
}
