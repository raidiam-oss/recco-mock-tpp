(function(){
    // Cached providers from API
    let cachedProviders = [];

    // Mock tariff templates - we'll apply these to real providers
    const TARIFF_TEMPLATES = [
        { name: 'Standard Variable', baseRate: 0.34, variance: 0.02 },
        { name: 'Fixed 12 Month', baseRate: 0.29, variance: 0.02 },
        { name: 'Green Energy Fixed', baseRate: 0.31, variance: 0.02 },
        { name: 'Economy 7', baseRate: 0.28, variance: 0.02 }
    ];

    // Generate mock tariffs for a provider
    function generateMockTariffs(providerName, seed) {
        // Use provider name hash as seed for consistent but varied rates
        const hash = providerName.split('').reduce((acc, char) => acc + char.charCodeAt(0), 0);
        const numTariffs = 2 + (hash % 2); // Each provider gets 2-3 tariffs

        const tariffs = [];
        for (let i = 0; i < numTariffs; i++) {
            const template = TARIFF_TEMPLATES[i % TARIFF_TEMPLATES.length];
            // Add slight variation based on provider
            const variation = ((hash + i * 17) % 100) / 1000 - 0.03;
            tariffs.push({
                name: template.name,
                rate: Math.max(0.25, template.baseRate + variation)
            });
        }
        return tariffs;
    }

    // Logging functionality
    const logContent = document.getElementById('logContent');
    const logContainer = document.getElementById('logContainer');

    function log(message) {
        const timestamp = new Date().toLocaleTimeString();
        const entry = document.createElement('div');
        entry.innerHTML = `<small style="color:#6b7280">${timestamp}</small> ${message}`;
        entry.style.marginBottom = '4px';
        logContent.appendChild(entry);
        logContent.scrollTop = logContent.scrollHeight;

        // Auto-open log on first message
        if (!logContainer.open && logContent.children.length === 1) {
            logContainer.open = true;
        }
    }

    // Fetch providers from API
    async function loadProviders() {
        try {
            const res = await fetch('/providers', { credentials: 'include' });
            const list = await res.json();
            cachedProviders = list.map(p => ({
                id: p.AuthorisationServerId,
                name: p.CustomerFriendlyName,
                tariffs: generateMockTariffs(p.CustomerFriendlyName)
            }));
            log(`providers: loaded ${cachedProviders.length} energy providers from API`);
        } catch (error) {
            log(`providers: error loading - ${error.message}`);
            // Fallback to empty list
            cachedProviders = [];
        }
    }

    // Get suppliers for postcode (returns all providers since we're mocking regional availability)
    function suppliersForPostcode(postcode) {
        // In a real app, you'd filter by postcode
        // For this demo, we return all available providers
        return cachedProviders;
    }

    // Estimate annual cost based on consumption and rate
    function estimateAnnualCost(annualKwh, tariff) {
        const standingCharge = 120; // £120 per year
        return Math.round(annualKwh * tariff.rate + standingCharge);
    }

    // Compute generic tariff comparison
    function computeGeneric(postcode) {
        const assumedKwh = 2800; // Average household consumption
        const rows = [];
        suppliersForPostcode(postcode).forEach(supplier => {
            supplier.tariffs.forEach(tariff => {
                rows.push({
                    tariff: tariff.name,
                    supplier: supplier.name,
                    rate: tariff.rate,
                    pounds: estimateAnnualCost(assumedKwh, tariff)
                });
            });
        });
        rows.sort((a, b) => a.pounds - b.pounds);
        return { rows, kwh: assumedKwh };
    }

    // Render tariff table
    function renderTable(rows, annualKwh) {
        const tbody = document.querySelector('#tariffTable tbody');
        tbody.innerHTML = rows.map(r => {
            const rateInPence = Math.round(r.rate * 100);
            return `<tr><td>${r.tariff}</td><td>${r.supplier}</td><td>${rateInPence}p</td><td>£${r.pounds}</td></tr>`;
        }).join('');

        // Update the kWh display
        document.getElementById('estimatedKwh').textContent = `${annualKwh.toLocaleString()} kWh`;
        document.getElementById('tableCard').style.display = 'block';
    }

    // Start OAuth flow
    async function startAuth(scopes) {
        log('fapi: building authorization request');

        const res = await fetch('/auth/build', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({ scopes: scopes.split(' ') })
        });
        const data = await res.json();

        // Update technical details panel
        updateTechnicalDetails(data);

        log(`fapi: client_id = ${data.client_id}`);
        log(`fapi: scopes = ${scopes}`);
        log(`fapi: PKCE challenge generated`);

        const finalizeRes = await fetch('/auth/finalize', {
            method: 'POST',
            credentials: 'include'
        });
        const finalizeData = await finalizeRes.json();

        if (finalizeData.auth_url) {
            log('fapi: redirecting to authorization server...');
            setTimeout(() => {
                location.href = finalizeData.auth_url;
            }, 500);
        }
    }

    // Technical details elements
    const scopesBox = document.getElementById('scopesBox');
    const scopeCell = document.getElementById('p_scope');
    const pResponseType = document.getElementById('p_response_type');
    const pClientId = document.getElementById('p_client_id');
    const pRedirect = document.getElementById('p_redirect_uri');
    const pCCMethod = document.getElementById('p_cc_method');
    const pChallenge = document.getElementById('p_code_challenge');
    const pState = document.getElementById('p_state');
    const pNonce = document.getElementById('p_nonce');
    const btnCopyScopes = document.getElementById('copyScopes');
    const btnCopyUrl = document.getElementById('copyUrl');

    let latestAuthURL = '';

    // Update technical details display
    function updateTechnicalDetails(data) {
        if (data.response_type) pResponseType.textContent = data.response_type;
        if (data.client_id) pClientId.textContent = data.client_id;
        if (data.redirect_uri) pRedirect.textContent = data.redirect_uri;
        if (data.code_challenge_method) pCCMethod.textContent = data.code_challenge_method;
        if (data.code_challenge) pChallenge.textContent = data.code_challenge;
        if (data.state) pState.textContent = data.state;
        if (data.nonce) pNonce.textContent = data.nonce;

        const scopes = ['openid', 'address', 'customer', 'readings'];
        scopesBox.textContent = JSON.stringify(scopes, null, 2);
        scopeCell.textContent = scopes.join(' ');

        latestAuthURL = ''; // Reset cached URL
    }

    // Copy handlers
    if (btnCopyScopes) {
        btnCopyScopes.addEventListener('click', () => {
            navigator.clipboard && navigator.clipboard.writeText(scopesBox.textContent);
            log('ui: scopes copied to clipboard');
        });
    }

    if (btnCopyUrl) {
        btnCopyUrl.addEventListener('click', async () => {
            if (!latestAuthURL) {
                const finalizeRes = await fetch('/auth/finalize', {
                    method: 'POST',
                    credentials: 'include'
                });
                const finalizeData = await finalizeRes.json();
                latestAuthURL = finalizeData.auth_url || '';
            }
            if (navigator.clipboard && latestAuthURL) {
                navigator.clipboard.writeText(latestAuthURL);
                log('ui: authorization URL copied to clipboard');
            }
        });
    }

    // Initialize technical details on page load
    async function initializeTechnicalDetails() {
        try {
            const scopes = ['openid', 'address', 'customer', 'readings'];
            const res = await fetch('/auth/build', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ scopes })
            });
            const data = await res.json();
            updateTechnicalDetails(data);
            log('technical: authorization parameters initialized');
        } catch (error) {
            log(`technical: error initializing - ${error.message}`);
        }
    }

    // Initialize
    log('init: Switcheroo app loaded');

    // Load providers from API on startup
    loadProviders();

    // Initialize technical details
    initializeTechnicalDetails();

    const postcodeEl = document.getElementById('postcode');

    // Show generic tariffs
    document.getElementById('showTariffs').addEventListener('click', async () => {
        // Ensure providers are loaded
        if (cachedProviders.length === 0) {
            log('providers: waiting for providers to load...');
            await loadProviders();
        }

        if (cachedProviders.length === 0) {
            log('error: no providers available');
            return;
        }

        const pc = (postcodeEl.value || 'unknown').toUpperCase();
        if (pc !== 'unknown') {
            log(`ui: postcode entered = "${pc}"`);
        }
        log(`tariffs: fetching generic tariffs for "${pc}"`);
        const result = computeGeneric(pc);
        log(`tariffs: ${result.rows.length} tariff options found`);
        log(`calc: estimated annual costs based on ${result.kwh} kWh (average usage)`);
        renderTable(result.rows, result.kwh);
        log('ui: generic tariff table rendered');
    });

    // Get personalised comparison
    document.getElementById('getPersonalised').addEventListener('click', () => {
        log('user: clicked "Get personalised comparison" (start FAPI flow)');
        startAuth('openid address customer readings');
    });

    // Sign in button
    document.getElementById('signin').addEventListener('click', () => {
        log('user: clicked "Sign in with RECCo"');
        startAuth('openid address customer readings');
    });
})();
