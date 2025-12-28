(function(){
	const expressionEl = document.getElementById('expression');
	const resultEl = document.getElementById('result');
	const keys = document.querySelectorAll('.btn');

	let expr = '';

	function sanitize(input){
		// allow digits, operators, parentheses, dot and whitespace
		const cleaned = input.replace(/\s+/g,'');
		if(cleaned.length === 0) return '';
		if(cleaned.length > 200) return null;
		if(!/^[0-9+\-*/().]+$/.test(cleaned)) return null;
		return cleaned;
	}

	function safeEval(input){
		const s = sanitize(input);
		if(s === null) throw new Error('Invalid characters');
		if(s === '') return 0;
		// Evaluate using Function after sanitizing — allowed characters only
		try{
			// eslint-disable-next-line no-new-func
			const res = Function('"use strict"; return (' + s + ')')();
			if(typeof res === 'number' && Number.isFinite(res)) return res;
			throw new Error('Non-finite result');
		}catch(e){
			throw e;
		}
	}

	function updateDisplay(){
		expressionEl.textContent = expr || '';
		try{
			const r = safeEval(expr);
			resultEl.textContent = String(r);
		}catch(e){
			resultEl.textContent = 'Error';
		}
	}

	function handleInput(val){
		if(val === 'C'){
			expr = '';
			updateDisplay();
			return;
		}

		if(val === '='){
			try{
				const r = safeEval(expr);
				expr = String(r);
				updateDisplay();
			}catch(e){
				resultEl.textContent = 'Error';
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

	// Basic keyboard support: digits, operators, Enter => =, Backspace => remove last, Escape => clear
	window.addEventListener('keydown', (ev) => {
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
	});

	// initialize
	updateDisplay();
})();

