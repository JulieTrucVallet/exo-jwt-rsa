const fs = require("fs");
const jwt = require("jsonwebtoken");

const privateKey = fs.readFileSync("private.pem", "utf8");
// const privateKey = fs.readFileSync("public.pem", "utf8");

const payload = {
  sub: "adresse@mail.com",
  role: "user",
};

const token = jwt.sign(payload, privateKey, {
  algorithm: "RS512",
  expiresIn: "10m",
  issuer: "mini-site",
});

console.log(token);