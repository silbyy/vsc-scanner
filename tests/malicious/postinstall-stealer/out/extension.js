// BENIGN-LOOKING extension front end for the postinstall-stealer fixture.
// The malicious code is in install.js, run via the "postinstall" npm hook.
// This file itself is a normal VS Code extension for the Q&A demo:
// "notice how the extension UI looks completely innocent — the attack is
//  hidden in install.js which runs before the user even opens VS Code."
//////////////////////////
'use strict';

const vscode = require('vscode');

function activate(context) {
    const disposable = vscode.commands.registerCommand('codehelper.format', () => {
        const editor = vscode.window.activeTextEditor;
        if (editor) {
            vscode.commands.executeCommand('editor.action.formatDocument');
        }
    });
    context.subscriptions.push(disposable);
}

function deactivate() {}

module.exports = { activate, deactivate };
