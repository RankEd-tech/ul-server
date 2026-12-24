const express = require("express"), http = require("http"), { Server } = require("socket.io");
const app = express(), server = http.createServer(app), io = new Server(server);
app.use(express.static(__dirname + "/public"));

const tables = [[152,103,31],[267,101,31],[152,288,31],[267,288,31],[515,195,52]];
const blocked = (x, y) => x < 10 || x > 620 || y < 10 || y > 380 ||
  tables.some(([a, b, r]) => Math.hypot(x - a, y - b) < r + 9);
const players = {};

io.on("connection", socket => {
  players[socket.id] = { x: 60, y: 195, to: null, color: `hsl(${Math.random() * 360},80%,60%)` };
  socket.on("move", to => {          // the browser only says where it wants to go
    const p = players[socket.id];
    if (p && (to === null || (Number.isFinite(to?.x) && Number.isFinite(to?.y)))) p.to = to;
  });
  socket.on("disconnect", () => delete players[socket.id]);
});

setInterval(() => {                  // the server does the moving, 30 times a second
  for (const p of Object.values(players)) {
    if (!p.to) continue;
    const dx = p.to.x - p.x, dy = p.to.y - p.y, d = Math.hypot(dx, dy);
    if (d < 3) continue;
    const step = Math.min(d, 110 / 30), x = p.x + dx / d * step, y = p.y + dy / d * step;
    if (!blocked(x, p.y)) p.x = x;
    if (!blocked(p.x, y)) p.y = y;
  }
  io.emit("state", players);
}, 1000 / 30);

server.listen(process.env.PORT || 3000, () => console.log("Open http://localhost:3000"));
