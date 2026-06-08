// BENIGN TEST FIXTURE — uses the Node.js fs module for local file operations only.
// No network access, no credential-path access.
// Expected result: LOW risk.  Should NOT trigger CREDENTIAL_STEALER.

'use strict';

const vscode = require('vscode');
const fs = require('fs');
const path = require('path');

/**
 * Counts the files in the current workspace root and shows the result.
 * Demonstrates legitimate fs use that should not be flagged as high-risk.
 */
function activate(context) {
    const disposable = vscode.commands.registerCommand(
        'fs-only.readWorkspace',
        () => {
            const folders = vscode.workspace.workspaceFolders;
            if (!folders || folders.length === 0) {
                vscode.window.showWarningMessage('No workspace folder open.');
                return;
            }
            const wsRoot = folders[0].uri.fsPath;
            const files = fs.readdirSync(wsRoot);
            vscode.window.showInformationMessage(
                `Workspace "${path.basename(wsRoot)}" has ${files.length} items.`
            );
        }
    );
    context.subscriptions.push(disposable);
}

function deactivate() {}

module.exports = { activate, deactivate };
