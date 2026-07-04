import FinchApp from "@/components/FinchApp";

// The entire app is client-side by necessity: keys and plaintext must never
// exist during SSR, and IndexedDB/WebCrypto are browser APIs.
export default function Home() {
  return <FinchApp />;
}
