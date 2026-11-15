'use strict';

// Model outputs are data, never file:// variables, templates, transforms or code.
// Network dispatch and budget reservations happen in the Python adapter beforehand.
module.exports = class CapturedResponse {
  id() { return 'sarasec-captured-response'; }
  async callApi(_prompt, context) {
    return {output: Buffer.from(context.vars.response_b64, 'base64').toString('utf8')};
  }
};
