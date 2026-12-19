import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "TRUSTLINE — Cryptographic Data Trust Fabric",
  description:
    "Register, fingerprint, sign, track and independently verify any digital file — without trusting the server.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
