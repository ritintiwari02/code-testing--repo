'use strict';

var server = require('server');
var digiGoldHelper = require('*/cartridge/scripts/util/digiGoldHelper');
var BasketMgr = require('dw/order/BasketMgr');
server.extend(module.superModule);

server.prepend('Show', function (req, res, next) {
    var data = res.getViewData();
    try {
        var basket = BasketMgr.getCurrentBasket();
        if (session.custom.isDigiGoldRedeemed) {
            digiGoldHelper.removePriceAdjustment(basket);
        }
        var digiGoldCheckoutRedeemption;
        if (req.currentCustomer && req.currentCustomer.profile) {
            digiGoldCheckoutRedeemption = req.session.privacyCache.get('digiGoldRedeemption');
            session.custom.isDigiGoldRedeemed = null;
            if (digiGoldCheckoutRedeemption != null) {
                req.session.privacyCache.set('digiGoldRedeemption', null);
            }
            data.digiGoldSessionRemoved = true;
            res.setViewData(data);
        } else {
            session.custom.isDigiGoldRedeemed = null;
            session.custom.userMobile = null;
            digiGoldCheckoutRedeemption = req.session.privacyCache.get('DigiGoldVerifiedUserRedeemption');
            if (digiGoldCheckoutRedeemption != null) {
                req.session.privacyCache.set('DigiGoldVerifiedUserRedeemption', null);
            }
            res.setViewData(data);
        }
    } catch (error) {
        data.digiGoldCheckoutSession = false;
        res.setViewData(data);
    }
    next();
});

module.exports = server.exports();
