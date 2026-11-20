const title = "Franken Surveillance: a security room built from $35 cameras";
const description =
  "Open-source software that joins cheap Wi-Fi cameras from any mix of makers into one live model of your property, tracks who is on it, keeps an append-only record and gives an AI agent a place to watch from.";

export const metadata = {
  metadataBase: new URL("https://franken-surveillance.com"),
  title,
  description,
  alternates: { canonical: "/" },
  openGraph: { type: "website", url: "/", siteName: "Franken Surveillance", title, description },
  twitter: { card: "summary_large_image", title, description },
};
export const viewport = { themeColor: "#080b10", colorScheme: "dark" };

export default function Layout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
