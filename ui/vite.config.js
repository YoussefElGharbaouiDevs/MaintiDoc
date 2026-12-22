import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// La version construite est servie par FastAPI. En développement, les appels passent par le même hôte.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../src/cybersecassist/api/static", emptyOutDir: true, assetsInlineLimit: 0 },
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
});
