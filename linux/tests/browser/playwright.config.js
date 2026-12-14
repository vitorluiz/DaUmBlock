const {defineConfig}=require('@playwright/test');
module.exports=defineConfig({testDir:'.',testMatch:'panel.spec.js',workers:1,timeout:60000,use:{browserName:'chromium',headless:true,launchOptions:{executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE||undefined},viewport:{width:1280,height:960}},reporter:'list'});
