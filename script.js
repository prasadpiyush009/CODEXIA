// ================= STATE ================= //
let rawData = [];
let detectionResults = null;
let cy = null;

// ================= DOM ================= //
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('csv-upload');
const fileInfo = document.getElementById('file-info');
const analyzeBtn = document.getElementById('analyze-btn');
const downloadBtn = document.getElementById('download-json');
const statusIndicator = document.getElementById('system-status');

// ================= TAB SWITCHING ================= //
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
  });
});

// ================= CYTOSCAPE INIT ================= //
function initGraph(elements = []) {
  if (cy) cy.destroy();
  cy = cytoscape({
    container: document.getElementById('cy'),
    elements,
    style: [
      {
        selector: 'node',
        style: {
          'background-color': '#9ca3af',
          'label': 'data(id)',
          'color': '#cbd5f5',
          'font-size': '9px',
          'width': 18,
          'height': 18,
          'text-valign': 'top',
          'text-margin-y': -4
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 1,
          'line-color': 'white',
          'target-arrow-color': '#475569',
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
          'opacity': 0.4
        }
      },
      {
        selector: '.suspicious',
        style: {
          'background-color': '#f59e0b',
          'width': 28,
          'height': 28,
          'border-width': 2,
          'border-color': '#f59e0b'
        }
      },
      {
        selector: '.ring-member',
        style: {
          'background-color': '#dc2626',
          'width': 34,
          'height': 34,
          'border-width': 3,
          'border-color': '#7f1d1d',
          'box-shadow': '0 0 25px rgba(220,38,38,0.6)'
        }
      },
      {
        selector: '.normal',
        style: {
          'background-color': '#4b5563', 
          'width': 8,
          'height': 8,
          'opacity': 0.5,
          'label': '' 
        }
      }
    ],
    layout: elements.length > 100 ? { name: 'grid' } : { name: 'cose', animate: false }
  });
}

// ================= FILE HANDLING ================= //
dropZone.addEventListener('click', () => fileInput.click());
dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  handleFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', e => handleFile(e.target.files[0]));

function handleFile(file) {
  if (!file || !file.name.endsWith('.csv')) {
    alert("Please upload a valid CSV file");
    return;
  }
  fileInfo.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
  Papa.parse(file, {
    header: true,
    skipEmptyLines: true,
    complete: results => {
      rawData = results.data;
      analyzeBtn.disabled = false;
      statusIndicator.textContent = "Data Loaded";
    }
  });
}

// ================= CORE ANALYSIS LOGIC ================= //
analyzeBtn.addEventListener('click', runAnalysis);
downloadBtn.addEventListener('click', downloadJSON);

function runAnalysis() {
  if (!rawData.length) return;

  statusIndicator.textContent = "Running DFS Analysis...";
  statusIndicator.classList.add("processing");
  analyzeBtn.disabled = true;

  setTimeout(() => {
    const startTime = performance.now();
    const graph = {};
    const inDegreeMap = {};
    const accounts = new Set();
    
    // 1. Graph Construction
    rawData.forEach(tx => {
      const from = tx.sender_id;
      const to = tx.receiver_id;
      if (!from || !to) return;

      accounts.add(from);
      accounts.add(to);

      if (!graph[from]) graph[from] = [];
      graph[from].push({ 
        to, 
        amount: parseFloat(tx.amount), 
        ts: new Date(tx.timestamp).getTime() / 1000 
      });
      inDegreeMap[to] = (inDegreeMap[to] || 0) + 1;
    });

    const suspiciousAccountsMap = new Map();
    const fraudRings = [];
    const visited = new Set();
    const recStack = new Set();

    function updateSuspicion(accId, score, pattern, ringId = null) {
      if (!suspiciousAccountsMap.has(accId)) {
        suspiciousAccountsMap.set(accId, {
          account_id: accId,
          suspicion_score: Math.min(score, 100),
          detected_patterns: [pattern],
          ring_id: ringId
        });
      } else {
        const existing = suspiciousAccountsMap.get(accId);
        existing.suspicion_score = Math.min(existing.suspicion_score + score, 100);
        if (!existing.detected_patterns.includes(pattern)) existing.detected_patterns.push(pattern);
        if (ringId) existing.ring_id = ringId;
      }
    }

    // 2. Cycle Detection (DFS)
    function findCycles(node, path = []) {
      visited.add(node);
      recStack.add(node);
      path.push(node);

      const neighbors = graph[node] || [];
      for (let edge of neighbors) {
        if (!visited.has(edge.to)) {
          findCycles(edge.to, [...path]);
        } else if (recStack.has(edge.to)) {
          const startIndex = path.indexOf(edge.to);
          const cyclePath = path.slice(startIndex);
          if (cyclePath.length >= 3) {
            const ringKey = [...cyclePath].sort().join('|');
            const isDuplicate = fraudRings.some(r => [...r.member_accounts].sort().join('|') === ringKey);
            
            if (!isDuplicate) {
              const ringId = `RING_${fraudRings.length + 1}`;
              fraudRings.push({
                ring_id: ringId,
                member_accounts: cyclePath,
                pattern_type: "Circular Multi-hop",
                risk_score: 98
              });
              cyclePath.forEach(acc => updateSuspicion(acc, 65, "Cycle Member", ringId));
            }
          }
        }
      }
      // Backtracking logic //
      recStack.delete(node);
      path.pop(); 
    }

    accounts.forEach(acc => {
      if (!visited.has(acc)) {
        findCycles(acc, []);
      }
    });

   // 3. Advanced Detection
    accounts.forEach(acc => {
      const outTransactions = graph[acc] || [];
      const inTransactions = rawData.filter(tx => tx.receiver_id === acc);

      // Layering Check
      inTransactions.forEach(inTx => {
        const inTime = new Date(inTx.timestamp).getTime();
        outTransactions.forEach(outTx => {
          const outTime = outTx.ts * 1000;
          const diff = (outTime - inTime) / 1000;
          if (diff > 0 && diff < 7200) { 
            updateSuspicion(acc, 35, "Rapid Pass-through (Layering)");
          }
        });
      });

      // Smurfing Check
      const smallInbound = inTransactions.filter(tx => parseFloat(tx.amount) < 5000);
      if (smallInbound.length >= 5) {
        updateSuspicion(acc, 40, `Smurfing Pattern (${smallInbound.length} small deposits)`);
      }

      // Fan-In/Out
      const outCount = outTransactions.length;
      const inCount = inDegreeMap[acc] || 0;
      if (outCount >= 5) updateSuspicion(acc, 20, `High Fan-Out (${outCount})`);
      if (inCount >= 10) updateSuspicion(acc, 25, `High Fan-In (${inCount})`);
    });

    const uniqueSuspicious = Array.from(suspiciousAccountsMap.values());
    const endTime = performance.now();

    detectionResults = {
      suspicious_accounts: uniqueSuspicious.sort((a,b) => b.suspicion_score - a.suspicion_score),
      fraud_rings: fraudRings,
      summary: {
        total_accounts_analyzed: accounts.size,
        suspicious_accounts_flagged: uniqueSuspicious.length,
        fraud_rings_detected: fraudRings.length,
        processing_time_seconds: parseFloat(((endTime - startTime) / 1000).toFixed(4))
      }
    };

    updateUI(detectionResults);
    visualizeGraph(accounts, graph, uniqueSuspicious, fraudRings);

    statusIndicator.textContent = "Analysis Complete";
    statusIndicator.classList.remove("processing");
    analyzeBtn.disabled = false;
    downloadBtn.disabled = false;
  }, 100);
}

// ================= UI & VISUALIZATION ================= //
function updateUI(results) {
  document.getElementById('stat-total').textContent = results.summary.total_accounts_analyzed;
  document.getElementById('stat-suspicious').textContent = results.summary.suspicious_accounts_flagged;
  document.getElementById('stat-rings').textContent = results.summary.fraud_rings_detected;
  document.getElementById('stat-time').textContent = results.summary.processing_time_seconds;

  const suspBody = document.querySelector('#suspicious-table tbody');
  suspBody.innerHTML = results.suspicious_accounts.map(acc => `
    <tr><td>${acc.account_id}</td><td>${acc.suspicion_score}</td><td>${acc.detected_patterns.join(', ')}</td></tr>
  `).join('') || '<tr><td colspan="3" class="empty-state">No suspicious activity</td></tr>';

  const ringsBody = document.querySelector('#rings-table tbody');
  ringsBody.innerHTML = results.fraud_rings.map(ring => `
    <tr><td>${ring.ring_id}</td><td>${ring.pattern_type}</td><td>${ring.member_accounts.length}</td></tr>
  `).join('') || '<tr><td colspan="3" class="empty-state">No rings detected</td></tr>';
}

function visualizeGraph(allAccounts, adjList, suspicious, rings) {
  const elements = [];
  const suspIds = new Set(suspicious.map(s => s.account_id));
  const ringMemberIds = new Set();
  rings.forEach(r => r.member_accounts.forEach(m => ringMemberIds.add(m)));

  allAccounts.forEach(acc => {
    let classes = ringMemberIds.has(acc) ? 'ring-member' : (suspIds.has(acc) ? 'suspicious' : 'normal');
    elements.push({ data: { id: acc }, classes });
  });

  Object.keys(adjList).forEach(source => {
    (adjList[source] || []).forEach(edge => {
      elements.push({ data: { source: source, target: edge.to } });
    });
  });

  initGraph(elements);
}

function downloadJSON() {
  if (!detectionResults) {
    alert("Pehle detection run karo!");
    return;
  }

  const data = JSON.stringify(detectionResults, null, 2);
  
  const blob = new Blob([data], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  
  const a = document.createElement('a');
  a.href = url;
  a.download = "fraud_report.json";
  document.body.appendChild(a);
  a.click();
  
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

initGraph([]);
