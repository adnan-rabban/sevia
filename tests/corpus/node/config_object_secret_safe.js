// Safe decoy fixture (MIT).
'use strict';

export const authConfig = {
  JWT_SECRET: process.env.JWT_SECRET,
  password: "Password must be at least 12 characters",
  secret: "<INSERT_SECRET>",
};
