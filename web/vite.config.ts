import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The build lands inside the Python package so `pip install qdaycheck` ships it.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: { outDir: "../src/qdaycheck/web_dist", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
});
