const fs = require("fs");
const jwt = require("jsonwebtoken");

const publicKey = fs.readFileSync("public.pem", "utf8");
// const publicKey = fs.readFileSync("private.pem", "utf8");
const token = process.argv[2];

try {
  const decoded = jwt.verify(token, publicKey, {
    algorithms: ["RS512"],
    issuer: "mini-site",
  });
  console.log("Token is valid");
  console.log(decoded);
} catch (err) {
  console.log("Token is invalid");
  console.log(err.message);
}