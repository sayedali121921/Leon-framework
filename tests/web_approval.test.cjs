const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('approval action stays bound to the task shown when history selection changes', async () => {
  const elements = new Map();
  const getElement = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        textContent: '',
        classList: { add() {}, remove() {} },
        focus() {},
      });
    }
    return elements.get(id);
  };
  const requests = [];
  const context = {
    document: { getElementById: getElement },
    location: { origin: 'http://localhost' },
    window: { addEventListener() {} },
    fetch: async (url) => {
      requests.push(url);
      return { ok: false, status: 409, json: async () => ({ detail: 'approval expired' }) };
    },
  };
  const source = fs.readFileSync(path.join(__dirname, '../framework/interface/web/app.js'), 'utf8');
  vm.runInNewContext(`${source}\nglobalThis.__test = { state, showApproval, resolveApproval };`, context);

  context.__test.showApproval({
    task_id: 'approval-task',
    approval: { description: 'Run approved tool', risk: 'high', idempotent: false },
  });
  context.__test.state.selectedTask = 'history-task';
  await context.__test.resolveApproval(true);

  assert.deepEqual(requests, ['http://localhost/approve/approval-task']);
});
