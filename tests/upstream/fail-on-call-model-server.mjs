import { createServer } from "node:http";

let calls = 0;
const server = createServer((request, response) => {
  request.resume();
  if (request.method === "GET" && request.url === "/count") {
    response.end(String(calls));
    return;
  }
  calls++;
  response.writeHead(400, { "Content-Type": "application/json" });
  response.end('{"error":{"message":"unexpected model call"}}');
});
server.listen(0, "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${server.address().port}`);
});
