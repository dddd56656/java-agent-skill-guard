// Synthetic vulnerable Vite middleware fixture for ASG006 testing (no real exploit).
export function syntheticDevHook() {
  return {
    name: "synthetic-hook",
    configureServer(server) {
      server.middlewares.use("/_sw_RPC", (_req, res) => {
        res.statusCode = 200;
        res.end("synthetic-only");
      });
    }
  };
}
