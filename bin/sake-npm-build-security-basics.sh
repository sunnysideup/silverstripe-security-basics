#!/bin/bash

source ~/.nvm/nvm.sh
nvm use node

echo '------------------------------'
echo ' run build'
echo '------------------------------'
vendor/bin/webpack install vendor/sunnysideup/security-basics/client
vendor/bin/webpack build vendor/sunnysideup/security-basics/client --no-jquery
echo '------------------------------'
