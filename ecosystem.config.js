module.exports = {
  apps : [
    {
      name   : "sentinel-fastapi",
      script : "venv/bin/uvicorn",
      args   : "main:app --host 0.0.0.0 --port 8000",
      interpreter: "none"
    },
    /* 
    {
      name   : "sentinel-tele-bot",
      script : "tele_gateway.py",
      interpreter: "venv/bin/python"
    },
    */
    {
      name   : "sentinel-wa-bot",
      script : "index.js",
      cwd    : "./wa_gateway",
      node_args: "--env-file=../.env",
      // Satu instance saja: dua proses yang memegang auth_info_baileys yang sama
      // akan saling menendang koneksi (status 440) dan merusak creds.json.
      instances: 1,
      exec_mode: "fork",
      // WhatsApp menahan reconnect agresif (428/429). Jangan biarkan PM2
      // restart-loop dan memperpanjang penalti.
      max_restarts: 10,
      restart_delay: 10000,
      kill_timeout: 5000
    }
  ]
}