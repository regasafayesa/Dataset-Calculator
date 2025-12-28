	if(loginForm){
		loginForm.addEventListener('submit', (ev)=>{
			ev.preventDefault();
			const u = (loginUserInput.value || '').trim();
			const p = (document.getElementById('loginPass').value || '').trim();
			if(!u || !p){
				if(loginOverlay) loginOverlay.classList.add('shake');
				setTimeout(()=>loginOverlay && loginOverlay.classList.remove('shake'),400);
				return;
			}
			// call server
			fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: u, pass: p }) })
				.then(r => { if(!r.ok) throw new Error('auth'); return r.json(); })
				.then(data => {
					token = data.token;
					authUser = data.user;
					localStorage.setItem('calc_token', token);
					localStorage.setItem('calc_user', authUser);
					updateAuthUI();
					renderHistory();
				})
				.catch(()=>{
					if(loginOverlay) loginOverlay.classList.add('shake');
					setTimeout(()=>loginOverlay && loginOverlay.classList.remove('shake'),400);
				});
		});
	}
					history = data || [];
					if(loginOverlay) loginOverlay.setAttribute('hidden','');
					if(calcEl) calcEl.removeAttribute('hidden');
					if(logoutBtn) logoutBtn.removeAttribute('hidden');
					if(userLabel) userLabel.textContent = authUser;
					renderHistory();
				})
				.catch(()=>{
					localStorage.removeItem('calc_token');
					token = null; authUser = null;
					if(loginOverlay) loginOverlay.removeAttribute('hidden');
					if(calcEl) calcEl.setAttribute('hidden','');
					if(logoutBtn) logoutBtn.setAttribute('hidden','');
					if(userLabel) userLabel.textContent = '';
					if(loginUserInput) loginUserInput.focus();
				});
		}else{
			if(loginOverlay) loginOverlay.removeAttribute('hidden');
			if(calcEl) calcEl.setAttribute('hidden','');
			if(logoutBtn) logoutBtn.setAttribute('hidden','');
			if(userLabel) userLabel.textContent = '';
			if(loginUserInput) loginUserInput.focus();
		}
	}

	let expr = '';

	function sanitize(input){
		// remove whitespace
		const cleaned = String(input).replace(/\s+/g, '');
		if(cleaned.length === 0) return '';
		if(cleaned.length > 400) return null;

		// basic allowed characters
		if(!/^[0-9+\-*/().]+$/.test(cleaned)) return null;

		// simple tokenizer to prevent invalid operator sequences
		const tokens = cleaned.match(/\d*\.?\d+|[+\-*/()]|\./g) || [];
		let prevIsOp = true; // allow unary minus at start
		let balance = 0;
		for(let i=0;i<tokens.length;i++){
			const t = tokens[i];
			if(t === '('){ balance++; prevIsOp = true; continue }
			if(t === ')'){ balance--; if(balance < 0) return null; prevIsOp = false; continue }
			if(/^[+\-*/]$/.test(t)){
				if(prevIsOp && t !== '-') return null; // only unary minus allowed after operator or '('
				prevIsOp = true;
				continue;
			}
			// number
			prevIsOp = false;
		}
		if(balance !== 0) return null;
		return cleaned;
	}

	function safeEval(input){
		const s = sanitize(input);
		if(s === null) throw new Error('Invalid expression');
		if(s === '') return 0;

		// final safety checks: no trailing operator
		if(/[+\-*/.]$/.test(s)) throw new Error('Incomplete expression');

		try{
			// eslint-disable-next-line no-new-func
			const res = Function('"use strict"; return (' + s + ')')();
			if(typeof res === 'number' && Number.isFinite(res)) return res;
			throw new Error('Non-finite result');
		}catch(e){
			throw new Error('Evaluation error');
		}
	}

	function updateDisplay(){
		expressionEl.textContent = expr || '';
		resultEl.classList.remove('error');
		try{
			const r = safeEval(expr);
			resultEl.textContent = String(r);
		}catch(e){
			resultEl.textContent = 'Error';
			resultEl.classList.add('error');
		}
	}

	function saveHistoryItem(e, r){
		try{
			const item = {e: String(e), r: String(r), t: Date.now()};
			// try server first
			if(token){
				fetch('/api/history', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
					body: JSON.stringify({ e: item.e, r: item.r })
				}).then(r=>{
					if(r.ok) return r.json();
					throw new Error('server');
				}).then(saved => {
					// refresh from server
					return fetch('/api/history', { headers: { Authorization: 'Bearer ' + token } });
				}).then(r=>r.json()).then(arr=>{ history = arr || []; localStorage.setItem('calc_history', JSON.stringify(history)); renderHistory(); }).catch(()=>{
					// fallback to local
					history.unshift(item);
					if(history.length > 50) history.length = 50;
					localStorage.setItem('calc_history', JSON.stringify(history));
					renderHistory();
				});
			}else{
				history.unshift(item);
				if(history.length > 50) history.length = 50;
				localStorage.setItem('calc_history', JSON.stringify(history));
				renderHistory();
			}
		}catch(_){}}
	}

	function renderHistory(){
		historyList.innerHTML = '';
		if(token){
			fetch('/api/history', { headers: { Authorization: 'Bearer ' + token } }).then(r=>{
				if(!r.ok) throw new Error('no');
				return r.json();
			}).then(arr => { history = arr || []; localStorage.setItem('calc_history', JSON.stringify(history)); fillHistoryList(); }).catch(()=>{ fillHistoryList(); });
		}else fillHistoryList();
	}

	function fillHistoryList(){
		history.forEach((it, idx) => {
			const li = document.createElement('li');
			li.tabIndex = 0;
			li.innerHTML = '<span class="expr">'+it.e+'</span><span class="res">'+it.r+'</span>';
			li.addEventListener('click', ()=>{
				expr = it.e;
				updateDisplay();
			});
			historyList.appendChild(li);
		});
	}

	function handleInput(val){
		if(!authUser) { if(loginOverlay) loginOverlay.removeAttribute('hidden'); return }
		if(val === 'C'){
			expr = '';
			updateDisplay();
			return;
		}

		if(val === 'back'){
			expr = expr.slice(0, -1);
			updateDisplay();
			return;
		}

		if(val === '%'){
			// convert last number into percentage (n -> n/100)
			const m = expr.match(/(-?\d*\.?\d+)$/);
			if(m){
				const n = m[1];
				expr = expr.slice(0, m.index) + '(' + (Number(n) / 100) + ')';
				updateDisplay();
			}
			return;
		}

		if(val === '±'){
			const m = expr.match(/(-?\d*\.?\d+)$/);
			if(m){
				const n = m[1];
				const toggled = String(-Number(n));
				expr = expr.slice(0, m.index) + toggled;
				updateDisplay();
			}
			return;
		}

		if(val === '='){
			try{
				const r = safeEval(expr);
				// push to history
				saveHistoryItem(expr, r);
				expr = String(r);
				updateDisplay();
			}catch(e){
				resultEl.textContent = 'Error';
				resultEl.classList.add('error');
			}
			return;
		}

		// Append value (numbers, operators, parentheses, dot)
		expr += String(val);
		updateDisplay();
	}

	keys.forEach(btn => {
		btn.addEventListener('click', () => {
			const v = btn.dataset.value;
			handleInput(v);
			btn.blur();
		});
	});

	// copy button
	if(copyBtn){
		copyBtn.addEventListener('click', async ()=>{
			try{
				await navigator.clipboard.writeText(resultEl.textContent || '');
				copyBtn.textContent = 'Copied';
				setTimeout(()=>copyBtn.textContent = 'Copy', 900);
			}catch(e){
				copyBtn.textContent = 'Err';
				setTimeout(()=>copyBtn.textContent = 'Copy', 900);
			}
		});
	}

	if(toggleHistoryBtn){
		toggleHistoryBtn.addEventListener('click', ()=>{
			if(historyPanel.hasAttribute('hidden')) historyPanel.removeAttribute('hidden');
			else historyPanel.setAttribute('hidden','');
		});
	}

	if(clearHistoryBtn){
		clearHistoryBtn.addEventListener('click', ()=>{
			history = [];
			localStorage.removeItem('calc_history');
			renderHistory();
		});
	}

	// initialize history render
	renderHistory();

	// navigation and BMI feature
	const navBtns = document.querySelectorAll('.nav-btn');
	const bmiPanel = document.getElementById('bmi');
	const bmiWeight = document.getElementById('bmiWeight');
	const bmiHeight = document.getElementById('bmiHeight');
	const bmiCalc = document.getElementById('bmiCalc');
	const bmiClear = document.getElementById('bmiClear');
	const bmiResult = document.getElementById('bmiResult');
	const yearEl = document.getElementById('year');

	function switchView(name){
		navBtns.forEach(b=>b.classList.toggle('active', b.dataset.view === name));
		if(name === 'bmi'){
			if(bmiPanel) bmiPanel.removeAttribute('hidden');
			if(calcEl) calcEl.style.display = 'block'; // calculator container remains but we hide its internal parts
			// hide calculator display and keys when on bmi
			document.querySelectorAll('.display,.keys,.toolbar,.history,.hint').forEach(el=>el.setAttribute('hidden',''));
		}else{
			if(bmiPanel) bmiPanel.setAttribute('hidden','');
			document.querySelectorAll('.display,.keys,.toolbar,.hint').forEach(el=>el.removeAttribute('hidden'));
			if(historyPanel) historyPanel.setAttribute('hidden','');
		}
	}

	navBtns.forEach(b => b.addEventListener('click', ()=>{
		const v = b.dataset.view;
		switchView(v);
	}));

	if(bmiCalc){
		bmiCalc.addEventListener('click', ()=>{
			if(!authUser) return;
			const w = parseFloat(bmiWeight.value);
			const hcm = parseFloat(bmiHeight.value);
			if(!w || !hcm){
				bmiResult.textContent = 'Enter weight and height';
				return;
			}
			const h = hcm / 100;
			const bmi = +(w / (h*h)).toFixed(1);
			let cat = '';
			if(bmi < 18.5) cat = 'Underweight';
			else if(bmi < 25) cat = 'Normal';
			else if(bmi < 30) cat = 'Overweight';
			else cat = 'Obese';
			bmiResult.textContent = bmi + ' — ' + cat;
		});
	}

	if(bmiClear){
		bmiClear.addEventListener('click', ()=>{ bmiWeight.value = ''; bmiHeight.value = ''; bmiResult.textContent = ''; });
	}

	// show current year
	if(yearEl) yearEl.textContent = new Date().getFullYear();

	// start on calculator view
	switchView('calculator');

	// Basic keyboard support: digits, operators, Enter => =, Backspace => remove last, Escape => clear
	window.addEventListener('keydown', (ev) => {
		if(!authUser) return;
		if(ev.key === 'Enter'){
			ev.preventDefault();
			handleInput('=');
			return;
		}
		if(ev.key === 'Escape'){
			handleInput('C');
			return;
		}
		if(ev.key === 'Backspace'){
			ev.preventDefault();
			expr = expr.slice(0, -1);
			updateDisplay();
			return;
		}

		// allow simple keys
		if(/^[0-9+\-*/().]$/.test(ev.key)){
			handleInput(ev.key);
			return;
		}

		// support '*' via x or X key (common on numpad layouts)
		if(ev.key === 'x' || ev.key === 'X'){
			handleInput('*');
			return;
		}
	});

	// allow paste to expression area
	window.addEventListener('paste', (ev)=>{
		if(!authUser) return;
		const text = (ev.clipboardData || window.clipboardData).getData('text');
		if(!text) return;
		ev.preventDefault();
		// append sanitized chunk if valid
		const cand = (expr || '') + text;
		if(sanitize(cand) !== null){
			expr = cand;
			updateDisplay();
		}
	});

	// copy result on click
	resultEl.addEventListener('click', async ()=>{
		if(!authUser) return;
		try{
			await navigator.clipboard.writeText(resultEl.textContent || '');
			resultEl.classList.add('copied');
			setTimeout(()=>resultEl.classList.remove('copied'),700);
		}catch(e){}
	});

	// login form
	if(loginForm){
		loginForm.addEventListener('submit', (ev)=>{
			ev.preventDefault();
			const u = (loginUserInput.value || '').trim();
			const p = (document.getElementById('loginPass').value || '').trim();
			if(!u || !p){
				if(loginOverlay) loginOverlay.classList.add('shake');
				setTimeout(()=>loginOverlay && loginOverlay.classList.remove('shake'),400);
				return;
			}
			authUser = u;
			localStorage.setItem('calc_user', authUser);
			updateAuthUI();
		});
	}

	if(logoutBtn){
		logoutBtn.addEventListener('click', ()=>{
			localStorage.removeItem('calc_user');
			localStorage.removeItem('calc_token');
			authUser = null; token = null;
			// try server logout (best-effort)
			fetch('/api/logout', { method: 'POST', headers: { Authorization: token ? 'Bearer ' + token : '' } }).finally(()=>{
				updateAuthUI();
			});
		});
	}

	// initialize auth UI
	updateAuthUI();

	// initialize
	updateDisplay();
})();

