const main = (config) => { config['proxy-groups'].push({name: 'FromScript', type: 'select', proxies: ['DIRECT']}); config.rules.unshift('DOMAIN,script.example,FromScript'); return config; };
