import { defineConfig } from "vite";

const target = process.env.NETPASSPORT_API_ORIGIN ?? "http://127.0.0.1:8000";
const proxy = { "/v1": { target, changeOrigin: true } };

export default defineConfig({
  server: { host: "127.0.0.1", port: 5173, strictPort: true, proxy },
  preview: { host: "0.0.0.0", port: 5173, strictPort: true, proxy },
});
