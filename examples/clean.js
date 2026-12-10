const el = document.createElement('div');
el.textContent = user.name;
document.body.appendChild(el);
const data = JSON.parse(payload);
dispatch[data.type];
