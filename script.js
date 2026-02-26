// Password Strength Checker
class PasswordStrengthChecker {
    constructor() {
        this.passwordInput = document.getElementById('passwordInput');
        this.toggleBtn = document.getElementById('toggleVisibility');
        this.eyeIcon = document.getElementById('eyeIcon');
        this.eyeOffIcon = document.getElementById('eyeOffIcon');
        this.generateBtn = document.getElementById('generateBtn');
        this.strengthText = document.getElementById('strengthText');
        this.strengthBar = document.getElementById('strengthBar');
        this.crackTime = document.getElementById('crackTime');
        this.suggestions = document.getElementById('suggestions');
        this.suggestionsList = document.getElementById('suggestionsList');
        
        this.requirements = {
            length: document.getElementById('req-length'),
            uppercase: document.getElementById('req-uppercase'),
            lowercase: document.getElementById('req-lowercase'),
            number: document.getElementById('req-number'),
            special: document.getElementById('req-special')
        };
        
        this.init();
    }
    
    init() {
        this.passwordInput.addEventListener('input', () => this.checkPassword());
        this.toggleBtn.addEventListener('click', () => this.toggleVisibility());
        this.generateBtn.addEventListener('click', () => this.generatePassword());
    }
    
    toggleVisibility() {
        const type = this.passwordInput.type === 'password' ? 'text' : 'password';
        this.passwordInput.type = type;
        this.eyeIcon.classList.toggle('hidden');
        this.eyeOffIcon.classList.toggle('hidden');
    }
    
    checkPassword() {
        const password = this.passwordInput.value;
        
        if (password.length === 0) {
            this.resetUI();
            return;
        }
        
        const analysis = this.analyzePassword(password);
        this.updateUI(analysis);
    }
    
    analyzePassword(password) {
        const checks = {
            length: password.length >= 8,
            uppercase: /[A-Z]/.test(password),
            lowercase: /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            special: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)
        };
        
        // Calculate entropy
        let poolSize = 0;
        if (checks.lowercase) poolSize += 26;
        if (checks.uppercase) poolSize += 26;
        if (checks.number) poolSize += 10;
        if (checks.special) poolSize += 33;
        
        const entropy = password.length * Math.log2(poolSize || 1);
        
        // Determine strength
        let strength = 'weak';
        let score = 0;
        
        const metRequirements = Object.values(checks).filter(Boolean).length;
        
        if (entropy < 28) {
            strength = 'weak';
            score = 1;
        } else if (entropy < 50) {
            strength = 'fair';
            score = 2;
        } else if (entropy < 70 || metRequirements < 5) {
            strength = 'good';
            score = 3;
        } else {
            strength = 'strong';
            score = 4;
        }
        
        // Adjust for very short passwords
        if (password.length < 6) {
            strength = 'weak';
            score = 1;
        }
        
        return {
            checks,
            entropy,
            strength,
            score,
            length: password.length
        };
    }
    
    estimateCrackTime(analysis) {
        const { entropy } = analysis;
        
        // Assume 10 billion guesses per second (distributed attack)
        const guessesPerSecond = 10e9;
        const totalGuesses = Math.pow(2, entropy);
        const seconds = totalGuesses / guessesPerSecond / 2; // Average case
        
        if (seconds < 1) {
            return 'Instantly';
        } else if (seconds < 60) {
            return `${Math.round(seconds)} seconds`;
        } else if (seconds < 3600) {
            return `${Math.round(seconds / 60)} minutes`;
        } else if (seconds < 86400) {
            return `${Math.round(seconds / 3600)} hours`;
        } else if (seconds < 31536000) {
            return `${Math.round(seconds / 86400)} days`;
        } else if (seconds < 3153600000) {
            return `${Math.round(seconds / 31536000)} years`;
        } else if (seconds < 315360000000) {
            return `${Math.round(seconds / 31536000)} centuries`;
        } else {
            return 'Millennia+';
        }
    }
    
    getSuggestions(analysis) {
        const suggestions = [];
        const { checks, length } = analysis;
        
        if (length < 8) {
            suggestions.push(`Add ${8 - length} more character${8 - length > 1 ? 's' : ''} (minimum 8)`);
        } else if (length < 12) {
            suggestions.push('Consider using 12+ characters for better security');
        }
        
        if (!checks.uppercase) {
            suggestions.push('Add uppercase letters (A-Z)');
        }
        if (!checks.lowercase) {
            suggestions.push('Add lowercase letters (a-z)');
        }
        if (!checks.number) {
            suggestions.push('Add numbers (0-9)');
        }
        if (!checks.special) {
            suggestions.push('Add special characters (!@#$...)');
        }
        
        // Check for common patterns
        const password = this.passwordInput.value;
        if (/^[a-zA-Z]+$/.test(password)) {
            suggestions.push('Mix in numbers and symbols to strengthen');
        }
        if (/^(.)\1+$/.test(password)) {
            suggestions.push('Avoid repeating the same character');
        }
        if (/^(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i.test(password)) {
            suggestions.push('Avoid sequential characters (123, abc)');
        }
        
        return suggestions;
    }
    
    updateUI(analysis) {
        const { checks, strength } = analysis;
        
        // Update requirements
        Object.keys(checks).forEach(key => {
            const element = this.requirements[key];
            if (checks[key]) {
                element.classList.add('met');
            } else {
                element.classList.remove('met');
            }
        });
        
        // Update strength text
        this.strengthText.textContent = strength.charAt(0).toUpperCase() + strength.slice(1);
        this.strengthText.className = 'strength-text ' + strength;
        
        // Update strength bar
        this.strengthBar.className = 'strength-bar ' + strength;
        
        // Update crack time
        const crackTime = this.estimateCrackTime(analysis);
        this.crackTime.textContent = `Estimated crack time: ${crackTime}`;
        this.crackTime.className = 'crack-time ' + (strength === 'strong' ? 'strong' : '');
        
        // Update suggestions
        const suggestionList = this.getSuggestions(analysis);
        if (suggestionList.length > 0 && strength !== 'strong') {
            this.suggestions.classList.remove('hidden');
            this.suggestionsList.innerHTML = suggestionList
                .map(s => `<li>${s}</li>`)
                .join('');
        } else {
            this.suggestions.classList.add('hidden');
        }
    }
    
    resetUI() {
        this.strengthText.textContent = '-';
        this.strengthText.className = 'strength-text';
        this.strengthBar.className = 'strength-bar';
        this.crackTime.textContent = 'Enter a password to see crack time estimate';
        this.crackTime.className = 'crack-time';
        this.suggestions.classList.add('hidden');
        
        Object.values(this.requirements).forEach(el => {
            el.classList.remove('met');
        });
    }
    
    generatePassword() {
        const length = 16;
        const lowercase = 'abcdefghijklmnopqrstuvwxyz';
        const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        const numbers = '0123456789';
        const special = '!@#$%^&*()_+-=[]{}|;:,.<>?';
        
        const allChars = lowercase + uppercase + numbers + special;
        let password = '';
        
        // Ensure at least one of each type
        password += lowercase[Math.floor(Math.random() * lowercase.length)];
        password += uppercase[Math.floor(Math.random() * uppercase.length)];
        password += numbers[Math.floor(Math.random() * numbers.length)];
        password += special[Math.floor(Math.random() * special.length)];
        
        // Fill the rest
        for (let i = 4; i < length; i++) {
            password += allChars[Math.floor(Math.random() * allChars.length)];
        }
        
        // Shuffle the password
        password = password.split('').sort(() => Math.random() - 0.5).join('');
        
        this.passwordInput.value = password;
        this.passwordInput.type = 'text';
        this.eyeIcon.classList.add('hidden');
        this.eyeOffIcon.classList.remove('hidden');
        
        this.checkPassword();
        
        // Flash effect on input
        this.passwordInput.style.background = 'rgba(16, 185, 129, 0.1)';
        setTimeout(() => {
            this.passwordInput.style.background = '';
        }, 300);
    }
}

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new PasswordStrengthChecker();
});
