import "./globals.css";
import AuthShell from "../components/AuthShell";

export const metadata = {
  title: "EAL Platform",
  description: "E-Health Accountability Layer prototype"
};

export default function RootLayout({
  children
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <AuthShell>{children}</AuthShell>
      </body>
    </html>
  );
}
