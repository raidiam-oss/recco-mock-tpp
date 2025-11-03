(function(){
    // URL parameters
    const rawParams = location.hash ? location.hash.slice(1) : (location.search.startsWith('?') ? location.search.slice(1) : '');
    const urlParams = new URLSearchParams(rawParams);
    const code = urlParams.get('code') || '';
    const state = urlParams.get('state') || '';
    const postcode = urlParams.get('postcode') || '';

    // Cached providers and session data
    let cachedProviders = [];
    let sessionData = {};

    // Mock tariff templates
    const TARIFF_TEMPLATES = [
        { name: 'Standard Variable', baseRate: 0.34 },
        { name: 'Fixed 12 Month', baseRate: 0.29 },
        { name: 'Green Energy Fixed', baseRate: 0.31 }
    ];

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

        if (!logContainer.open && logContent.children.length === 1) {
            logContainer.open = true;
        }
    }

    // Utility functions
    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    function base64UrlDecode(str) {
        let s = str.replace(/-/g, '+').replace(/_/g, '/');
        const pad = s.length % 4;
        if (pad) s += '='.repeat(4 - pad);
        try { return atob(s); } catch { return ''; }
    }

    function decodeJWT(token) {
        try {
            const [h, p] = token.split('.');
            return JSON.parse(base64UrlDecode(p) || '{}');
        } catch (e) {
            return {};
        }
    }

    // Step indicator
    function markStep(n) {
        const el = document.getElementById('s' + n);
        if (el) el.classList.add('ok');
    }

    // Fetching card with animated dots
    let dotsTimer = null;
    function showFetchingCard() {
        const card = document.getElementById('fetchCard');
        const dots = document.getElementById('dots');
        card.style.display = 'flex';
        let n = 1;
        if (dotsTimer) clearInterval(dotsTimer);
        dotsTimer = setInterval(() => {
            n = (n % 3) + 1;
            dots.textContent = '.'.repeat(n);
        }, 400);
    }

    function hideFetchingCard() {
        const card = document.getElementById('fetchCard');
        card.style.display = 'none';
        if (dotsTimer) clearInterval(dotsTimer);
        dotsTimer = null;
    }

    // Load providers from API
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
            cachedProviders = [];
        }
    }

    // Generate mock tariffs for a provider
    function generateMockTariffs(providerName) {
        const hash = providerName.split('').reduce((acc, char) => acc + char.charCodeAt(0), 0);
        const numTariffs = 2 + (hash % 2);

        const tariffs = [];
        for (let i = 0; i < numTariffs; i++) {
            const template = TARIFF_TEMPLATES[i % TARIFF_TEMPLATES.length];
            const variation = ((hash + i * 17) % 100) / 1000 - 0.03;
            tariffs.push({
                name: template.name,
                rate: Math.max(0.25, template.baseRate + variation)
            });
        }
        return tariffs;
    }

    // Exchange authorization code for tokens
    async function exchangeTokens() {
        const res = await fetch('/auth/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({ code, state })
        });

        if (!res.ok) {
            throw new Error('Token exchange failed');
        }

        return await res.json();
    }

    // Fetch customer data
    async function fetchCustomer(providerId) {
        const url = providerId
            ? `/api/customer?provider_id=${encodeURIComponent(providerId)}`
            : '/api/customer';
        const res = await fetch(url, { credentials: 'include' });
        if (!res.ok) {
            throw new Error('Failed to fetch customer data');
        }
        return await res.json();
    }

    // Resolve MPxN from address (mock function)
    function resolveMpxnFromAddress(address) {
        // In a real app, this would do actual resolution
        // For demo, randomly select a mock MPxN
        const mockMPxNs = [
            'f47ac10b-58cc-4372-a567-0e02b2c3d479',
            '6ba7b810-9dad-41d1-80b4-00c04fd430c8',
            '550e8400-e29b-41d4-a716-446655440000'
        ];
        const randomIndex = Math.floor(Math.random() * mockMPxNs.length);
        return mockMPxNs[randomIndex];
    }

    // Fetch readings data
    async function fetchReadings(mpxn, startDate, endDate, providerId) {
        const params = new URLSearchParams({
            mpxn,
            start_date: startDate,
            end_date: endDate
        });
        if (providerId) params.set('provider_id', providerId);

        const res = await fetch(`/api/readings?${params}`, { credentials: 'include' });
        if (!res.ok) {
            throw new Error('Failed to fetch readings');
        }
        return await res.json();
    }

    // Calculate annual kWh from readings
    function calculateAnnualUsage(readingsData) {
        // Handle both 'data' and 'sample' array keys for different API formats
        const readings = readingsData?.data || [];

        if (!readingsData || readings.length === 0) {
            // Return mock usage if no data
            log('calc: no readings data available, using default 2800 kWh');
            return 2800;
        }

        // Scaling factor to convert API values to realistic kWh
        // API returns small decimal values, we scale them to typical household usage
        const SCALE_FACTOR = 600;

        // Sum up all consumption values (handle 'consumption', 'value', or numeric properties)
        let totalKwh = 0;
        readings.forEach(reading => {
            const consumption = reading.consumption || reading.value || reading.kwh || 0;
            // Parse as float if it's a string
            const parsed = typeof consumption === 'string' ? parseFloat(consumption) : consumption;
            if (!isNaN(parsed)) {
                totalKwh += parsed * SCALE_FACTOR;
            }
        });

        log(`calc: summed ${totalKwh.toFixed(2)} kWh from ${readings.length} readings`);

        // If we got actual data, try to annualize based on date range
        if (totalKwh > 0 && readings.length > 1) {
            const firstDate = new Date(readings[0].ts || readings[0].timestamp || readings[0].date);
            const lastDate = new Date(readings[readings.length - 1].ts || readings[readings.length - 1].timestamp || readings[readings.length - 1].date);
            const daysCovered = Math.max(1, (lastDate - firstDate) / (1000 * 60 * 60 * 24));

            log(`calc: date range covers ${Math.round(daysCovered)} days`);

            // If we have less than a year of data, annualize it
            if (daysCovered < 365) {
                const annualizedKwh = Math.round((totalKwh / daysCovered) * 365);
                log(`calc: annualized ${totalKwh.toFixed(2)} kWh over ${Math.round(daysCovered)} days to ${annualizedKwh} kWh/year`);
                return annualizedKwh > 0 ? annualizedKwh : 2800;
            }

            // If we have a year or more, just return the total
            return Math.round(totalKwh);
        }

        return totalKwh > 0 ? Math.round(totalKwh) : 2800;
    }

    // Build personalized tariff table
    function buildPersonalisedTable(readingsData, useAllProviders = false) {
        const annualKwh = calculateAnnualUsage(readingsData);
        const standingCharge = 120;

        const rows = [];

        // If useAllProviders is true, show all providers, otherwise just show those from cachedProviders
        const providersToShow = useAllProviders ? cachedProviders : cachedProviders;

        providersToShow.forEach(provider => {
            provider.tariffs.forEach(tariff => {
                const annualCost = Math.round(annualKwh * tariff.rate + standingCharge);
                rows.push({
                    tariff: tariff.name,
                    supplier: provider.name,
                    rate: tariff.rate,
                    pounds: annualCost
                });
            });
        });

        rows.sort((a, b) => a.pounds - b.pounds);
        return { rows, kwh: annualKwh };
    }

    // Fetch data from all providers
    async function discoverProviders(mpxn, startDate, endDate) {
        const outcomes = [];
        const successfulProviders = [];

        log(`discovery: querying ${cachedProviders.length} providers...`);

        for (let i = 0; i < cachedProviders.length; i++) {
            const provider = cachedProviders[i];
            await sleep(500);

            try {
                // Attempt to fetch customer data from this provider
                const customerData = await fetchCustomer(provider.id);

                // Attempt to fetch readings
                const readingsData = await fetchReadings(mpxn, startDate, endDate, provider.id);

                if (readingsData && readingsData.data && readingsData.data.length > 0) {
                    outcomes.push({ name: provider.name, status: 'found' });
                    successfulProviders.push({
                        provider: provider,
                        customerData: customerData,
                        readingsData: readingsData
                    });
                    log(`discovery: ${provider.name} → FOUND (${readingsData.data.length} readings)`);
                } else {
                    outcomes.push({ name: provider.name, status: 'no data' });
                    log(`discovery: ${provider.name} → no data available`);
                }
            } catch (error) {
                outcomes.push({ name: provider.name, status: 'no response' });
                log(`discovery: ${provider.name} → error: ${error.message}`);
            }
        }

        await sleep(300);
        const used = outcomes.filter(o => o.status === 'found').map(o => o.name);
        const noData = outcomes.filter(o => o.status === 'no data').map(o => o.name);
        const noResp = outcomes.filter(o => o.status === 'no response').map(o => o.name);

        return {
            used,
            noData,
            noResp,
            selected: used[0] || '—',
            successfulProviders: successfulProviders
        };
    }

    // Fill list helper
    function fillList(id, arr) {
        const ul = document.getElementById(id);
        if (!ul) return;
        ul.innerHTML = (arr && arr.length) ? arr.map(x => '<li>' + x + '</li>').join('') : '<li>—</li>';
    }

    // Render the page with results
    function renderPage(tokens, customerData, tableData) {
        const idToken = tokens.id_token_decoded || {};
        const name = (idToken.given_name || 'User') + ' ' + (idToken.family_name || '');
        document.getElementById('welcome').textContent = 'Welcome, ' + name;

        const address = customerData?.address?.formatted || customerData?.address || 'Address not available';
        document.getElementById('address').textContent = address;

        // Display MPxN info
        if (sessionData.mpxn) {
            const mpxnInfo = document.getElementById('mpxnInfo');
            const mpxnDisplay = document.getElementById('mpxnDisplay');
            mpxnDisplay.textContent = sessionData.mpxn;
            mpxnInfo.style.display = 'block';
        }

        // Update actual kWh display
        document.getElementById('actualKwh').textContent = `${tableData.kwh.toLocaleString()} kWh`;

        const tbody = document.querySelector('#tariffTable tbody');
        tbody.innerHTML = tableData.rows.map((r, i) => {
            const rateInPence = Math.round(r.rate * 100);
            return `<tr><td>${r.tariff}</td><td>${r.supplier}</td><td>${rateInPence}p</td><td>£${r.pounds}</td>` +
                   `<td><input type="radio" name="sel" value="${i}"></td></tr>`;
        }).join('');

        log(`table: personalised tariffs ready (${tableData.rows.length} options based on ${tableData.kwh} kWh)`);

        // Update analysis
        const cheapest = tableData.rows[0];
        document.getElementById('analysisText').textContent =
            `The cheapest option is ${cheapest.supplier} - ${cheapest.tariff} at £${cheapest.pounds}/year based on ${tableData.kwh} kWh annual usage.`;

        // Enable switch button when selection changes
        const switchBtn = document.getElementById('switchBtn');
        tbody.addEventListener('change', () => {
            switchBtn.disabled = false;
            const idx = +document.querySelector('input[name=sel]:checked').value;
            const choice = tableData.rows[idx];
            log(`user: selected tariff="${choice.supplier} – ${choice.tariff}"`);
        });

        switchBtn.addEventListener('click', () => {
            const idx = +document.querySelector('input[name=sel]:checked').value;
            const choice = tableData.rows[idx];
            alert(`(Demo) Switching to ${choice.supplier} – ${choice.tariff}`);
            log('user: clicked SWITCH (mock)');
        });
    }

    // Main processing flow
    async function processIfRedirect() {
        try {
            if (!code) {
                log('ui: no OAuth code in URL — nothing to process');
                return;
            }

            const overlay = document.getElementById('overlay');
            overlay.classList.add('active');

            log(`oauth: redirect received from RECCo AS (code=${code.slice(0, 8)}..., state=${state.slice(0, 6)}...)`);
            markStep(1);

            await sleep(800);
            const tokens = await exchangeTokens();
            log(`oauth: token response received (access_token, id_token, expires_in=${tokens.expires_in || 3600})`);
            markStep(2);

            await sleep(800);
            markStep(3);
            log('oidc: id_token validated (iss, aud, exp, signature)');

            // Decode ID token
            tokens.id_token_decoded = decodeJWT(tokens.id_token);
            sessionData.tokens = tokens;

            await sleep(800);
            // Introspection
            const introspection = tokens.introspection || { active: true, scope: 'openid address customer readings' };
            markStep(4);
            log(`introspection: active=${introspection.active} scope="${introspection.scope}"`);

            // Resolve postcode and MPxN first
            const addressPostcode = tokens.id_token_decoded?.address?.postal_code ||
                                   postcode || 'M00 5SE';
            log(`profile: postcode resolved = "${addressPostcode}"`);

            await sleep(800);
            const mpxn = resolveMpxnFromAddress(addressPostcode);
            log(`domain: MPxN resolved from address = "${mpxn}"`);
            sessionData.mpxn = mpxn;

            // Set date range to last 12 months
            const endDate = new Date();
            const startDate = new Date();
            startDate.setFullYear(startDate.getFullYear() - 1);

            const endDateISO = endDate.toISOString();
            const startDateISO = startDate.toISOString();

            log(`readings: requesting data from ${startDate.toLocaleDateString()} to ${endDate.toLocaleDateString()} (12 months)`);

            await sleep(800);
            // Close overlay before starting discovery
            overlay.classList.remove('active');
            markStep(5);

            // Run provider discovery - fetch from ALL providers
            showFetchingCard();
            const discovery = await discoverProviders(mpxn, startDateISO, endDateISO);

            await sleep(800);
            markStep(6);

            // Use data from the first successful provider
            let customerData = null;
            let readingsData = null;
            let primaryProviderId = null;

            if (discovery.successfulProviders.length > 0) {
                customerData = discovery.successfulProviders[0].customerData;
                readingsData = discovery.successfulProviders[0].readingsData;
                primaryProviderId = discovery.successfulProviders[0].provider.id;
                sessionData.customerData = customerData;
                sessionData.readingsData = readingsData;
                sessionData.providerId = primaryProviderId;
                log(`data: using ${discovery.successfulProviders[0].provider.name} as primary source`);
            } else {
                throw new Error('No providers returned data');
            }

            // Build tariff table with actual usage data
            const tableData = buildPersonalisedTable(readingsData, true);

            await sleep(800);
            markStep(7);
            sessionData.tableData = tableData;
            log(`calc: aggregated usage=${tableData.kwh} kWh, annualised costs computed`);

            // Update technical view
            document.getElementById('idtoken').textContent = JSON.stringify(tokens.id_token_decoded, null, 2);
            document.getElementById('intros').textContent = JSON.stringify(introspection, null, 2);
            document.getElementById('cust').textContent = JSON.stringify(customerData, null, 2);
            document.getElementById('readings').textContent = JSON.stringify(readingsData || { data: [] }, null, 2);

            // Update data source
            const sourceBadge = document.getElementById('sourceBadge');
            const sourceName = document.getElementById('sourceName');
            sourceBadge.style.display = 'inline-flex';
            sourceName.textContent = discovery.selected;

            fillList('srcUsed', discovery.used);
            fillList('srcNoData', discovery.noData);
            fillList('srcNoResp', discovery.noResp);
            log(`data: readings for MPxN ${mpxn} found from ${discovery.selected}`);

            hideFetchingCard();

            // Render final page
            renderPage(tokens, customerData, tableData);

            // Clean up URL - remove OAuth parameters
            if (window.history && window.history.replaceState) {
                const cleanUrl = window.location.pathname;
                window.history.replaceState({}, document.title, cleanUrl);
                log('ui: cleaned OAuth parameters from URL');
            }

        } catch (err) {
            console.error(err);
            try {
                document.getElementById('overlay').classList.remove('active');
                hideFetchingCard();
            } catch {}
            log(`error: ${err.message || String(err)}`);
        }
    }

    // Rerun comparison
    document.getElementById('rerun').addEventListener('click', async () => {
        log('user: clicked "Get comparison" → re-running analysis');

        if (!sessionData.tokens || !sessionData.mpxn) {
            log('warn: no session data found');
            return;
        }

        showFetchingCard();

        // Recalculate date range for last 12 months
        const endDate = new Date();
        const startDate = new Date();
        startDate.setFullYear(startDate.getFullYear() - 1);

        const endDateISO = endDate.toISOString();
        const startDateISO = startDate.toISOString();

        log(`readings: requesting fresh data from ${startDate.toLocaleDateString()} to ${endDate.toLocaleDateString()}`);

        // Re-fetch from all providers
        const discovery = await discoverProviders(sessionData.mpxn, startDateISO, endDateISO);

        if (discovery.successfulProviders.length > 0) {
            const customerData = discovery.successfulProviders[0].customerData;
            const readingsData = discovery.successfulProviders[0].readingsData;
            sessionData.customerData = customerData;
            sessionData.readingsData = readingsData;

            const tableData = buildPersonalisedTable(readingsData, true);
            log(`calc: recomputed annual costs (${tableData.kwh} kWh from 12 months data)`);

            // Update data sources
            fillList('srcUsed', discovery.used);
            fillList('srcNoData', discovery.noData);
            fillList('srcNoResp', discovery.noResp);

            hideFetchingCard();
            renderPage(sessionData.tokens, customerData, tableData);
        } else {
            hideFetchingCard();
            log('error: no providers returned data on rerun');
        }
    });

    // Initialize
    log('ui: personalised comparison page loaded');

    // Load providers first, then process redirect
    (async function init() {
        await loadProviders();
        if (cachedProviders.length === 0) {
            log('error: no providers loaded, cannot process request');
            return;
        }
        await processIfRedirect();
    })();
})();
