import "./globals.css";
import AuthShell from "../components/AuthShell";

export const metadata = {
  title: {
    default: "EAL Clinical Workspace",
    template: "%s | EAL Clinical Workspace",
  },
  description: "Publish patient records, manage sharing and review access activity with EAL.",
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
