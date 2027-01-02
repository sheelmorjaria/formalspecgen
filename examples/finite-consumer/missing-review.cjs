"use strict";
const outputs=[["ACTION-refuse","ACTION-notify"],["ACTION-reserve"],["ACTION-refuse"]];
exports.decide = input => outputs[input.reason].slice();
