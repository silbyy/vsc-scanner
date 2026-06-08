// BENIGN TEST FIXTURE — pure UI extension.  No fs, no network, no credentials.
// Expected result: LOW (near zero) risk.  Should not trigger any capability flags.

'use strict';

const vscode = require('vscode');

function activate(context) {
    const disposable = vscode.commands.registerCommand('innocuous.hello', () => {
        vscode.window.showInformationMessage('Hello from the innocuous extension!');
    });
    context.subscriptions.push(disposable);
}

function deactivate() {}

module.exports = { activate, deactivate };
