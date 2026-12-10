import type { Metadata } from 'next';
import { JetBrains_Mono, Plus_Jakarta_Sans } from 'next/font/google';
import './globals.css';

const sansFont = Plus_Jakarta_Sans({
  subsets: ['latin'],
  variable: '--font-sans',
  display: 'swap',
});

const monoFont = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'cuashield | Multimodal CUA Firewall & Attack Lab',
  description:
    'Live pre-action DOM contrast, ancestor opacity, ARIA divergence, and spatial raycasting firewall for Computer-Use and browser agents.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${sansFont.variable} ${monoFont.variable}`}>
      <body className="font-sans antialiased bg-[#080b0d] text-[#e6edf3] min-h-screen">
        {children}
      </body>
    </html>
  );
}
