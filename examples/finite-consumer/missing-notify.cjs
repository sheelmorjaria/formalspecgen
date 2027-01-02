"use strict";
const outputs=[["ACTION-refuse"],["ACTION-reserve"],["ACTION-refuse","ACTION-review"]];
exports.decide = input => outputs[input.reason].slice();
