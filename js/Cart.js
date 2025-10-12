'use strict';

var server = require('server');
var digiGoldHelper = require('*/cartridge/scripts/util/digiGoldHelper');
var BasketMgr = require('dw/order/BasketMgr');
var Logger = require('dw/system/Logger').getLogger('cart', 'cart');

server.extend(module.superModule);

/**
 * Privacy cache management utility for centralized handling
 */
var PrivacyCacheManager = {
    CACHE_KEYS: {
        DIGI_GOLD_REDEMPTION: 'digiGoldRedeemption',
        DIGI_GOLD_VERIFIED_USER: 'DigiGoldVerifiedUserRedeemption'
    },
    
    /**
     * Safely clear privacy cache entry
     * @param {Object} session - Request session object
     * @param {string} key - Cache key to clear
     */
    clearCacheEntry: function(session, key) {
        try {
            if (session && session.privacyCache && typeof session.privacyCache.get === 'function') {
                var cacheValue = session.privacyCache.get(key);
                if (cacheValue !== null && cacheValue !== undefined) {
                    session.privacyCache.set(key, null);
                    Logger.debug('Privacy cache cleared for key: {0}', key);
                }
            }
        } catch (error) {
            Logger.error('Failed to clear privacy cache for key {0}: {1}', key, error.message);
        }
    }
};

/**
 * Session validation utility
 */
var SessionValidator = {
    /**
     * Safely set session custom property with validation
     * @param {string} property - Property name
     * @param {*} value - Value to set
     */
    setCustomProperty: function(property, value) {
        try {
            if (typeof session !== 'undefined' && session.custom) {
                // Validate property name to prevent injection
                if (typeof property === 'string' && property.match(/^[a-zA-Z][a-zA-Z0-9_]*$/)) {
                    session.custom[property] = value;
                    Logger.debug('Session custom property set: {0}', property);
                } else {
                    Logger.error('Invalid session property name: {0}', property);
                }
            }
        } catch (error) {
            Logger.error('Failed to set session custom property {0}: {1}', property, error.message);
        }
    },
    
    /**
     * Safely get session custom property
     * @param {string} property - Property name
     * @returns {*} Property value or null
     */
    getCustomProperty: function(property) {
        try {
            if (typeof session !== 'undefined' && session.custom && 
                typeof property === 'string' && property.match(/^[a-zA-Z][a-zA-Z0-9_]*$/)) {
                return session.custom[property];
            }
        } catch (error) {
            Logger.error('Failed to get session custom property {0}: {1}', property, error.message);
        }
        return null;
    }
};

server.prepend('Show', function (req, res, next) {
    var data = res.getViewData();
    
    try {
        var basket = BasketMgr.getCurrentBasket();
        
        // Use secure session property access
        var isDigiGoldRedeemed = SessionValidator.getCustomProperty('isDigiGoldRedeemed');
        if (isDigiGoldRedeemed) {
            digiGoldHelper.removePriceAdjustment(basket);
        }
        
        var digiGoldCheckoutRedeemption;
        
        // Validate request object structure
        if (req && req.currentCustomer && req.currentCustomer.profile && req.session) {
            // Authenticated user flow
            digiGoldCheckoutRedeemption = req.session.privacyCache.get(PrivacyCacheManager.CACHE_KEYS.DIGI_GOLD_REDEMPTION);
            
            // Secure session property clearing
            SessionValidator.setCustomProperty('isDigiGoldRedeemed', null);
            
            // Standardized null check with centralized cache management
            if (digiGoldCheckoutRedeemption !== null && digiGoldCheckoutRedeemption !== undefined) {
                PrivacyCacheManager.clearCacheEntry(req.session, PrivacyCacheManager.CACHE_KEYS.DIGI_GOLD_REDEMPTION);
            }
            
            data.digiGoldSessionRemoved = true;
            res.setViewData(data);
            
        } else if (req && req.session) {
            // Non-authenticated user flow
            SessionValidator.setCustomProperty('isDigiGoldRedeemed', null);
            SessionValidator.setCustomProperty('userMobile', null);
            
            digiGoldCheckoutRedeemption = req.session.privacyCache.get(PrivacyCacheManager.CACHE_KEYS.DIGI_GOLD_VERIFIED_USER);
            
            // Standardized null check with centralized cache management
            if (digiGoldCheckoutRedeemption !== null && digiGoldCheckoutRedeemption !== undefined) {
                PrivacyCacheManager.clearCacheEntry(req.session, PrivacyCacheManager.CACHE_KEYS.DIGI_GOLD_VERIFIED_USER);
            }
            
            res.setViewData(data);
        } else {
            Logger.warn('Invalid request structure in Cart Show prepend');
            data.digiGoldCheckoutSession = false;
            res.setViewData(data);
        }
        
    } catch (error) {
        // Comprehensive error logging with specific error details
        Logger.error('Error in Cart Show prepend: {0}. Stack: {1}', error.message, error.stack || 'No stack trace available');
        
        // Set safe fallback state
        data.digiGoldCheckoutSession = false;
        data.digiGoldSessionRemoved = false;
        res.setViewData(data);
        
        // Continue execution but log the error for monitoring
    }
    
    next();
});

module.exports = server.exports();