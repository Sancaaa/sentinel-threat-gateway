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
      node_args: "--env-file=../.env"
    }
  ]
}