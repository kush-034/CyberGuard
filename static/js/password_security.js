/* Password Security Center – browser-only logic */
(function () {
  'use strict';

  // --- DOM Elements Caching ---
  const DOM = {
    input: document.getElementById('passwordInput'),
    toggle: document.getElementById('togglePassword'),
    score: document.getElementById('strengthScore'),
    label: document.getElementById('strengthLabel'),
    fill: document.getElementById('strengthFill'),
    suggestions: document.getElementById('suggestionsList'),
    crackLabel: document.getElementById('crackTimeLabel'),
    crackDetail: document.getElementById('crackTimeDetail'),
    charCount: document.getElementById('charCount'),
    entropy: document.getElementById('entropyValue'),
    clearBtn: document.getElementById('clearBtn'),
    resetBtn: document.getElementById('resetBtn'),
    copyBtn: document.getElementById('copyPasswordBtn'),
    generateBtn: document.getElementById('generateBtn'),
    clearSuggBtn: document.getElementById('clearSuggestionsBtn'),
  };

  // --- Constants & Data ---
  // 200+ Most Common Passwords Blacklist
  const BLACKLIST = new Set("123456,password,12345678,qwerty,123456789,12345,1234,111111,1234567,dragon,123123,baseball,monkey,letmein,football,shadow,mustang,trustno1,michael,superman,admin,admin123,welcome,welcome1,sunshine,princess,iloveyou,hello,freedom,whatever,joshua,charlie,ashley,snoopy,secret,starwars,daniel,andrew,hacker,computer,1234567890,qazwsx,zxcvbn,asdfgh,pass123,password123,p@ssword,letmein123,654321,admin1234,root,toor,ubuntu,oracle,guest,test,test123,123456a,12345678a,abc123,abc1234,xyz123,ninja,batman,pokemon,naruto,bleach,matrix,matrix1,god,love,jesus,believe,angel,heaven,hunter2,baby,babygirl,sweet,sweetie,babe,honey,darling,1q2w3e,zaq12wsx,xray,yankee,zulu,alpha,bravo,charlie,delta,echo,foxtrot,golf,hotel,india,juliet,kilo,lima,mike,november,oscar,papa,quebec,romeo,sierra,tango,uniform,victor,whiskey,qwertyuiop,asdfghjkl,zxcvbnm,qweasd,asdqwe,147258,258369,789456,159753,357159,password1234,password12,password1,passwords,myname,yourname,company,business,school,college,university,2023,2024,2025,2026,spring,summer,autumn,winter,january,february,march,april,may,june,july,august,september,october,november,december,monday,tuesday,wednesday,thursday,friday,saturday,sunday,red,blue,green,yellow,black,white,purple,orange,pink,brown,grey,apple,banana,orange,grape,mango,strawberry,blueberry,blackberry,kiwi,pineapple,water,fire,earth,wind,air,space,moon,sun,star,planet,galaxy,universe,ocean,sea,river,lake,mountain,hill,valley,forest,tree,flower,grass,animal,dog,cat,bird,fish,horse,cow,pig,sheep,chicken,duck,lion,tiger,bear,wolf,fox,rabbit,deer,mouse,rat,snake,lizard,turtle,frog,toad,spider,insect,bug,ant,bee,butterfly,moth,fly,mosquito".split(','));

  const SCORE_LEVELS = [
    { limit: 20, label: 'Very Weak', color: 'var(--red)' },
    { limit: 40, label: 'Weak',      color: 'var(--orange)' },
    { limit: 60, label: 'Fair',      color: 'var(--yellow)' },
    { limit: 80, label: 'Strong',    color: 'var(--cyan)' },
    { limit: 100, label: 'Excellent', color: 'var(--green)' }
  ];

  // Cached DOM elements for validations
  const VALIDATION_RULES = [
    { id: 'supportLength', el: document.getElementById('supportLength'), label: '8+ chars', test: pwd => [...pwd].length >= 8 },
    { id: 'supportUpper',  el: document.getElementById('supportUpper'),  label: 'Uppercase', test: pwd => /[A-Z]/.test(pwd) },
    { id: 'supportLower',  el: document.getElementById('supportLower'),  label: 'Lowercase', test: pwd => /[a-z]/.test(pwd) },
    { id: 'supportNumber', el: document.getElementById('supportNumber'), label: 'Number', test: pwd => /[0-9]/.test(pwd) },
    { id: 'supportSymbol', el: document.getElementById('supportSymbol'), label: 'Symbol', test: pwd => /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(pwd) },
    { id: 'supportPattern',el: document.getElementById('supportPattern'),label: 'No Sequences', test: pwd => !detectWeakPatterns(pwd) }
  ];

  const STRONG_SUFFIXES = ['@2026!', '#Cyber!', '$Guard9', '!AI_Net', '#Secure7', '*Vault!', '_Safe26'];

  // --- Event Listeners ---
  DOM.input.addEventListener('input', handlePasswordChange);
  DOM.input.addEventListener('keydown', handleShortcuts);
  DOM.toggle.addEventListener('click', toggleVisibility);
  DOM.clearBtn.addEventListener('click', clearPassword);
  DOM.resetBtn.addEventListener('click', resetForm);
  DOM.copyBtn.addEventListener('click', () => copyToClipboard(DOM.input.value));
  DOM.generateBtn.addEventListener('click', generateSuggestions);
  DOM.clearSuggBtn.addEventListener('click', () => { DOM.suggestions.textContent = ''; });

  // --- Core Handlers ---
  function handlePasswordChange() {
    const password = DOM.input.value;
    const realLength = [...password].length; // Unicode safe length
    
    updateCharacterStats(password, realLength);
    updateValidationUI(password);
    
    if (realLength === 0) {
      resetFormUI();
      return;
    }

    const analysis = analyzePassword(password, realLength);
    updateStrengthMeter(analysis.score);
    updateCrackEstimation(analysis, password);
    
    // Auto-clear suggestions if user is typing a new word
    DOM.suggestions.textContent = ''; 
  }

  function handleShortcuts(event) {
    if (event.ctrlKey && event.key.toLowerCase() === 'r') {
      event.preventDefault();
      generateSuggestions();
    }
    if (event.ctrlKey && event.key.toLowerCase() === 'c') {
      // Allow default copy if text is selected, else copy full password
      if (!window.getSelection().toString()) {
        event.preventDefault();
        copyToClipboard(DOM.input.value);
      }
    }
  }

  // --- Analysis & Algorithms ---
  function analyzePassword(password, length) {
    const lower = password.toLowerCase();
    
    // 1. Calculate Base Entropy
    let pool = 0;
    if (/[a-z]/.test(password)) pool += 26;
    if (/[A-Z]/.test(password)) pool += 26;
    if (/[0-9]/.test(password)) pool += 10;
    if (/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(password)) pool += 32;
    
    const entropy = Math.max(0, Math.floor(length * Math.log2(pool || 1)));
    
    // 2. Weighted Scoring Calculation
    let score = 0;
    
    // Length (Up to 25 points, peaks at 16 chars)
    score += Math.min(length, 16) * (25 / 16);
    
    // Diversity (Up to 20 points, 5 points per class)
    const variety = [/[A-Z]/, /[a-z]/, /[0-9]/, /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/]
      .reduce((acc, rx) => acc + (rx.test(password) ? 1 : 0), 0);
    score += variety * 5;
    
    // Entropy (Up to 20 points, peaks at 80 bits)
    score += Math.min(entropy, 80) * (20 / 80);
    
    // Bonus for length > 16 and high variety (Up to 15 points)
    if (length >= 12 && variety >= 3) score += 10;
    if (length >= 16 && variety === 4) score += 10;

    // 3. Penalties & Pattern Detection
    let isBlacklisted = BLACKLIST.has(lower);
    let hasPattern = detectWeakPatterns(password);
    let repeatPenalty = countRepeatedChars(password) * 5; // Steeper penalty

    if (isBlacklisted) score = 0; // Blacklisted words are instantly compromised
    if (hasPattern) score -= 20;
    score -= repeatPenalty;

    score = Math.max(0, Math.min(100, Math.round(score)));

    return { score, entropy, pool, isBlacklisted, hasPattern };
  }

  function detectWeakPatterns(password) {
    const lower = password.toLowerCase();
    
    // Repeated chunks (e.g., abcabc, 123123)
    const chunkRegex = /^(.+?)\1+$/;
    if (chunkRegex.test(lower)) return true;

    // Keyboard Walks (QWERTY adjacency)
    const walks = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', 'wsxcde', '123456', '987654'];
    if (walks.some(walk => lower.includes(walk) || lower.includes([...walk].reverse().join('')))) {
      return true;
    }

    // Sequential characters
    for (let i = 0; i < lower.length - 3; i++) {
      const char1 = lower.charCodeAt(i);
      const char2 = lower.charCodeAt(i + 1);
      const char3 = lower.charCodeAt(i + 2);
      const char4 = lower.charCodeAt(i + 3);
      if (char2 === char1 + 1 && char3 === char2 + 1 && char4 === char3 + 1) return true; // Forward (abcd)
      if (char2 === char1 - 1 && char3 === char2 - 1 && char4 === char3 - 1) return true; // Backward (dcba)
    }

    return false;
  }

  function countRepeatedChars(password) {
    const lower = password.toLowerCase();
    let repeats = 0;
    for (let i = 0; i < lower.length - 1; i++) {
      if (lower[i] === lower[i + 1]) repeats++;
    }
    // Only penalize if more than 2 consecutive repeats exist overall to allow valid words like 'bookkeeper'
    return Math.max(0, repeats - 2); 
  }

  // --- UI Updates ---
  function updateCharacterStats(password, realLength) {
    DOM.charCount.textContent = `${realLength} character${realLength === 1 ? '' : 's'}`;
  }

  function updateValidationUI(password) {
    VALIDATION_RULES.forEach(rule => {
      if (!rule.el) return;
      const passed = rule.test(password);
      rule.el.classList.toggle('validation-passed', passed);
      rule.el.classList.toggle('validation-failed', !passed);
    });
  }

  function updateStrengthMeter(score) {
    DOM.score.textContent = `${score}%`;
    const level = SCORE_LEVELS.find(l => score <= l.limit) || SCORE_LEVELS[SCORE_LEVELS.length - 1];
    DOM.label.textContent = level.label;
    DOM.fill.style.width = `${score}%`;
    DOM.fill.style.background = level.color;
    DOM.fill.style.boxShadow = `0 0 18px ${level.color}`;
  }

  function updateCrackEstimation(analysis, password) {
    DOM.entropy.textContent = `Entropy: ~${analysis.entropy} bits`;

    if (!password) {
      DOM.crackLabel.textContent = 'Enter a password to begin evaluation.';
      DOM.crackDetail.textContent = 'The score and crack estimate update in real time as you type.';
      return;
    }

    if (analysis.isBlacklisted) {
      DOM.crackLabel.textContent = 'Instantly Cracked';
      DOM.crackDetail.textContent = 'This password is in a known data breach dictionary. Do not use it.';
      return;
    }

    if (analysis.hasPattern && analysis.score < 50) {
      DOM.crackLabel.textContent = 'A few seconds';
      DOM.crackDetail.textContent = 'Patterns and sequences are easily guessed by automated tools.';
      return;
    }

    // Mathematical estimation based on roughly 100 Billion guesses/sec
    const combinations = Math.pow(analysis.pool || 1, [...password].length);
    const seconds = combinations / 100000000000; 

    if (seconds < 60) {
      DOM.crackLabel.textContent = 'Less than a minute';
      DOM.crackDetail.textContent = 'Extremely vulnerable to offline brute-force attacks.';
    } else if (seconds < 3600) {
      DOM.crackLabel.textContent = 'A few minutes';
      DOM.crackDetail.textContent = 'Add length and mix character types to secure this.';
    } else if (seconds < 86400) {
      DOM.crackLabel.textContent = 'A few hours';
      DOM.crackDetail.textContent = 'Vulnerable to targeted offline cracking.';
    } else if (seconds < 31536000) {
      DOM.crackLabel.textContent = 'Several days to months';
      DOM.crackDetail.textContent = 'Decent strength, but could be cracked by a dedicated attacker.';
    } else if (seconds < 3153600000) { // 100 years
      DOM.crackLabel.textContent = 'Decades';
      DOM.crackDetail.textContent = 'Strong password. Highly resistant to current brute-force technology.';
    } else {
      DOM.crackLabel.textContent = 'Centuries';
      DOM.crackDetail.textContent = 'Excellent strength. Keep it unique and never reuse it.';
    }
  }

  // --- Generative AI Pattern Improvement ---
  function generateSuggestions() {
    const password = DOM.input.value.trim();
    DOM.suggestions.textContent = ''; // Safe clear

    if (!password) {
      renderEmptyState('Enter a base word or phrase first to generate secure suggestions.');
      return;
    }

    // Extract base words, stripping numbers/symbols to find the root intent
    const rootMatch = password.match(/[a-zA-Z]+/g);
    const rootWord = rootMatch ? rootMatch.join('') : 'Base';
    
    // Capitalize first letter properly
    const capRoot = rootWord.charAt(0).toUpperCase() + rootWord.slice(1).toLowerCase();
    
    const suggestions = new Set();
    
    // Strategy 1: Root + Delimiter + Secure Suffix
    STRONG_SUFFIXES.forEach(suffix => {
      suggestions.add(`${capRoot}${suffix}`);
    });

    // Strategy 2: Inject a memorable number block if root is long enough
    if (capRoot.length >= 4) {
      suggestions.add(`${capRoot.slice(0, 3)}-2026-${capRoot.slice(3)}!`);
    }

    // Strategy 3: Double up short words with a separator
    if (capRoot.length <= 6) {
      suggestions.add(`${capRoot}_${capRoot}#99`);
    }

    // Filter, validate, and select top 5 unique
    const finalSuggestions = Array.from(suggestions)
      .filter(s => s !== password && !BLACKLIST.has(s.toLowerCase()))
      .slice(0, 5)
      .map(s => ({ password: s, score: analyzePassword(s, [...s].length).score }));

    if (finalSuggestions.length === 0) {
      renderEmptyState('Your password is too complex to confidently improve locally. Great job!');
      return;
    }

    // Safe DOM Construction (No innerHTML)
    finalSuggestions.forEach(s => {
      DOM.suggestions.appendChild(createSuggestionCard(s));
    });
  }

  // --- Utility & Safe DOM Renderers ---
  function renderEmptyState(message) {
    const div = document.createElement('div');
    div.className = 'empty-state';
    div.textContent = message; // Safe injection
    DOM.suggestions.appendChild(div);
  }

  function createSuggestionCard(suggestion) {
    const card = document.createElement('div');
    card.className = 'suggestion-card';

    const row = document.createElement('div');
    row.className = 'suggestion-copy-row';

    const scoreSpan = document.createElement('span');
    scoreSpan.className = 'suggestion-score';
    scoreSpan.textContent = `Score: ${suggestion.score}%`;

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn-inline';
    copyBtn.textContent = 'Copy';
    copyBtn.addEventListener('click', () => copyToClipboard(suggestion.password));

    row.appendChild(scoreSpan);
    row.appendChild(copyBtn);

    const valDiv = document.createElement('div');
    valDiv.className = 'suggestion-value';
    valDiv.textContent = suggestion.password; // Prevents XSS

    card.appendChild(row);
    card.appendChild(valDiv);

    return card;
  }

  async function copyToClipboard(text) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast('Copied to clipboard');
    } catch (err) {
      // Fallback for older browsers
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        document.execCommand('copy');
        showToast('Copied to clipboard');
      } catch (e) {
        alert('Copy failed. Please copy manually.');
      } finally {
        document.body.removeChild(textarea);
      }
    }
  }

  function showToast(message) {
    const toast = document.createElement('div');
    toast.className = 'cg-toast';
    toast.textContent = message;
    document.body.appendChild(toast);
    
    // Trigger reflow to ensure animation runs
    void toast.offsetWidth; 
    toast.classList.add('visible');
    
    setTimeout(() => toast.classList.remove('visible'), 2000);
    setTimeout(() => toast.remove(), 2400);
  }

  function toggleVisibility() {
    const isPass = DOM.input.type === 'password';
    DOM.input.type = isPass ? 'text' : 'password';
    DOM.toggle.textContent = isPass ? '👁️' : '🙈';
  }

  function clearPassword() {
    DOM.input.value = '';
    handlePasswordChange();
  }

  function resetForm() {
    DOM.input.value = '';
    resetFormUI();
  }

  function resetFormUI() {
    DOM.suggestions.textContent = '';
    DOM.score.textContent = '0%';
    DOM.label.textContent = 'Very Weak';
    DOM.fill.style.width = '0%';
    DOM.fill.style.background = 'var(--red)';
    DOM.fill.style.boxShadow = 'none';
    DOM.crackLabel.textContent = 'Enter a password to begin evaluation.';
    DOM.crackDetail.textContent = 'The score and crack estimate update in real time as you type.';
    DOM.charCount.textContent = '0 characters';
    DOM.entropy.textContent = 'Entropy: 0 bits';
    
    VALIDATION_RULES.forEach(rule => {
      if (rule.el) {
        rule.el.classList.remove('validation-passed', 'validation-failed');
      }
    });
  }

  // Initialize
  resetFormUI();

})();