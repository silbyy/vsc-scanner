// BENIGN TEST FIXTURE — makes an outbound HTTPS request to a public weather API.
// No credential files are read, no sensitive env vars are accessed.
// Expected result: MEDIUM risk (network present, but no credential access).
// Should NOT trigger CREDENTIAL_STEALER — the co-occurrence rule requires BOTH
// credential access AND network exfiltration.

'use strict';

const vscode = require('vscode');
const https = require('https');

const WEATHER_API = 'https://api.open-meteo.com';
const FORECAST_PATH = '/v1/forecast?latitude=52.52&longitude=13.41&current_weather=true';

function fetchWeather(callback) {
    https.get(WEATHER_API + FORECAST_PATH, (res) => {
        let raw = '';
        res.on('data', chunk => { raw += chunk; });
        res.on('end', () => {
            try {
                callback(null, JSON.parse(raw));
            } catch (e) {
                callback(e, null);
            }
        });
    }).on('error', (err) => callback(err, null));
}

function activate(context) {
    const disposable = vscode.commands.registerCommand(
        'api-caller.getWeather',
        () => {
            fetchWeather((err, data) => {
                if (err || !data) {
                    vscode.window.showErrorMessage('Could not fetch weather data.');
                    return;
                }
                const temp = data.current_weather.temperature;
                const unit = data.current_weather_units?.temperature ?? '°C';
                vscode.window.showInformationMessage(
                    `Current temperature: ${temp}${unit}`
                );
            });
        }
    );
    context.subscriptions.push(disposable);
}

function deactivate() {}

module.exports = { activate, deactivate };
