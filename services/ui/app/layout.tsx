import "./globals.css";
import AuthShell from "../components/AuthShell";

export const metadata = {
  title: {
    default: "EAL Platform",
    template: "%s | EAL Platform",
  },
  description: "Privacy-aware clinical data exchange with ledger-backed accountability evidence.",
};

export const viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: "#08282d",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <AuthShell>{children}</AuthShell>
      </body>
    </html>
  );
}
