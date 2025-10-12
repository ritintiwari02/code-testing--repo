'use strict';

var server = require('server');

var Resource = require('dw/web/Resource');
var URLUtils = require('dw/web/URLUtils');
var Site = require('dw/system/Site');

const digigoldGiftingHelper = require('*/cartridge/scripts/util/digigoldGiftingHelper');
const digiGoldHelper = require('*/cartridge/scripts/util/digiGoldHelper');
const digigoldGiftingMessagingHelper = require('*/cartridge/scripts/helpers/digigoldGiftingMessagingHelper');
const DIGIGOLD_GIFT_ENABLED = Site.current.getCustomPreferenceValue('enableDigigoldGifting');
const DIGIGOLD_GIFT_NOTIFICATION_ENABLED = Site.current.getCustomPreferenceValue('enableDigigoldGiftingNotification');
const DIGIGOLD_GIFT_EXPIRY_DAYS = Site.current.getCustomPreferenceValue('digigoldGiftingExpiryDays');

// Security Enhancement: Input validation patterns
const VALIDATION_PATTERNS = {
    phoneNumber: /^[+]?[1-9]\d{1,14}$/,
    amount: /^\d+(\.\d{1,2})?$/,
    email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    name: /^[a-zA-Z\s]{1,50}$/
};

// Security Enhancement: Input sanitization function
function sanitizeInput(input) {
    if (typeof input !== 'string') return input;
    return input.replace(/[<>\"'&]/g, function(match) {
        const escapeMap = {
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            '&': '&amp;'
        };
        return escapeMap[match];
    });
}

// Security Enhancement: Data sanitization for responses
function sanitizeUserData(userData) {
    if (!userData) return null;
    
    return {
        firstName: sanitizeInput(userData.firstName),
        // Remove sensitive fields like email, phone, etc.
        // Only include necessary public information
    };
}

// Security Enhancement: Centralized session management
function clearSessionCache(req, cacheKey) {
    try {
        var sessionData = req.session.privacyCache.get(cacheKey);
        if (sessionData != null) {
            req.session.privacyCache.set(cacheKey, '');
        }
    } catch (error) {
        // Log error but don't expose to client
        console.error('Session cache clear error for key: ' + cacheKey);
    }
}

// Security Enhancement: Standardized error handling
function getGenericErrorMessage(errorType) {
    const errorMessages = {
        'validation': Resource.msg('digigold.gift.validation.error', 'digigoldgifting', 'Invalid input provided'),
        'authentication': Resource.msg('digigold.gift.auth.error', 'digigoldgifting', 'Authentication required'),
        'authorization': Resource.msg('digigold.gift.auth.error', 'digigoldgifting', 'Access denied'),
        'general': Resource.msg('digigold.gift.general.error', 'digigoldgifting', 'An error occurred. Please try again.')
    };
    return errorMessages[errorType] || errorMessages['general'];
}

// Security Enhancement: Input validation middleware
function validateFormData(formData) {
    const errors = [];
    
    if (formData.receivers_phone_number) {
        const sanitizedPhone = sanitizeInput(formData.receivers_phone_number);
        if (!VALIDATION_PATTERNS.phoneNumber.test(sanitizedPhone)) {
            errors.push('Invalid phone number format');
        }
    }
    
    if (formData.digigold_gift_amount) {
        const sanitizedAmount = sanitizeInput(formData.digigold_gift_amount);
        if (!VALIDATION_PATTERNS.amount.test(sanitizedAmount)) {
            errors.push('Invalid amount format');
        }
    }
    
    if (formData.receivers_email_address) {
        const sanitizedEmail = sanitizeInput(formData.receivers_email_address);
        if (!VALIDATION_PATTERNS.email.test(sanitizedEmail)) {
            errors.push('Invalid email format');
        }
    }
    
    if (formData.receiver_first_name) {
        const sanitizedName = sanitizeInput(formData.receiver_first_name);
        if (!VALIDATION_PATTERNS.name.test(sanitizedName)) {
            errors.push('Invalid name format');
        }
    }
    
    return {
        isValid: errors.length === 0,
        errors: errors
    };
}

server.get('Send', function (req, res, next) {
    // Security Enhancement: Consistent feature flag checking
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.redirect(URLUtils.url('DigiGold-Show'));
        return next();
    }
    
    var canonicalURL = URLUtils.abs('DigigoldGifting-Claim');
    var metadata = { title: Resource.msg('digigold.page.title', 'digigold', null) };
    var pageAttribute = Resource.msg('digigold.gift.send.gift.page.attribute', 'digigoldgifting', null);

    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;
    
    // Security Enhancement: Sanitize error message from query string
    var technicalErrorMessage = req.querystring.error ? sanitizeInput(req.querystring.error) : null;

    // Prepare the default Rendering for Digigold Send Gift
    var renderingTemplate = 'DigigoldGifting/digiGoldSendGift';
    var renderingObject = {
        CurrentPageMetaData: metadata,
        canonicalUrl: canonicalURL,
        pageAttribute: pageAttribute,
        isCurrentCustomerAuthenticated: isCurrentCustomerAuthenticated,
        technicalErrorMessage: technicalErrorMessage,
        isdCode: '+91'
    };

    if (isCurrentCustomerAuthenticated && currentCustomerProfile) {
        var isdCode = digiGoldHelper.getISDCode(currentCustomerProfile, res, next);

        // Security Enhancement: Centralized session management
        clearSessionCache(req, 'DigiGoldService');

        // Prepare Renderings for Non KYC Verified Customers
        renderingTemplate = 'digigold/kycForm';
        renderingObject = {
            CurrentPageMetaData: metadata,
            canonicalUrl: canonicalURL,
            pageAttribute: pageAttribute,
            redirectTo: URLUtils.url('DigiGold-Buy'),
            isdCode: isdCode,
            // Security Enhancement: Sanitize user data
            name: sanitizeInput(currentCustomerProfile.firstName + ' ' + currentCustomerProfile.lastName)
        };

        var digigoldGiftSenderDetails = digigoldGiftingHelper.getDigigoldGiftSenderDetails(currentCustomerProfile);

        if (digigoldGiftSenderDetails.isKYCVerified) {
            // Prepare Renderings for KYC Verified Customers
            renderingTemplate = 'DigigoldGifting/digiGoldSendGift';
            renderingObject = {
                CurrentPageMetaData: metadata,
                canonicalUrl: canonicalURL,
                pageAttribute: pageAttribute,
                isCurrentCustomerAuthenticated: isCurrentCustomerAuthenticated,
                isdCode: isdCode,
                digiGoldService: digigoldGiftSenderDetails.fetchGoldPriceRes,
                userbalance: digigoldGiftSenderDetails.fetchUserBalanceRes,
                // Security Enhancement: Sanitize customer data
                customer: sanitizeUserData(currentCustomerProfile),
                technicalErrorMessage: technicalErrorMessage
            };
        }
    }

    res.render(renderingTemplate, renderingObject);
    next();
});

server.post('SendVerify', function (req, res, next) {
    // Security Enhancement: Consistent feature flag checking
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.json({
            success: false,
            errorMessage: getGenericErrorMessage('authorization')
        });
        return next();
    }
    
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var formData = req.form;
    var sendVerifyResponse = {
        success: false
    };

    try {
        if (!isCurrentCustomerAuthenticated) {
            sendVerifyResponse.errorMessage = getGenericErrorMessage('authentication');
            res.json(sendVerifyResponse);
            return next();
        }

        var currentCustomerProfile = currentCustomerRaw.profile;

        // Security Enhancement: Input validation
        if (!formData || !formData.receivers_phone_number || !formData.digigold_gift_amount || !formData.digigold_sell_price) {
            sendVerifyResponse.errorMessage = getGenericErrorMessage('validation');
            res.json(sendVerifyResponse);
            return next();
        }

        // Security Enhancement: Validate and sanitize form data
        var validationResult = validateFormData(formData);
        if (!validationResult.isValid) {
            sendVerifyResponse.errorMessage = getGenericErrorMessage('validation');
            res.json(sendVerifyResponse);
            return next();
        }

        // Sanitize form data
        var sanitizedFormData = {
            receivers_phone_number: sanitizeInput(formData.receivers_phone_number),
            digigold_gift_amount: sanitizeInput(formData.digigold_gift_amount),
            digigold_sell_price: sanitizeInput(formData.digigold_sell_price),
            receivers_email_address: sanitizeInput(formData.receivers_email_address),
            receiver_first_name: sanitizeInput(formData.receiver_first_name)
        };

        if (currentCustomerProfile.phoneMobile === sanitizedFormData.receivers_phone_number) {
            sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.receiver.phone.is.same.as.sender', 'digigoldgifting', null);
        } else {
            var giftingAmountVerifyObj = digigoldGiftingHelper.verifyGiftingAmountWithMinMaxPriceValue(sanitizedFormData);
            if (giftingAmountVerifyObj.isValid) {
                var digigoldGiftReceiverDetails = digigoldGiftingHelper.getDigigoldGiftReceiverDetails(sanitizedFormData.receivers_phone_number);

                if (digigoldGiftReceiverDetails.isReceiverRegistered && digigoldGiftReceiverDetails.isReceiverKYCVerified) {
                    var digigoldGiftSenderDetails = digigoldGiftingHelper.getDigigoldGiftSenderDetails(currentCustomerProfile);
                    var senderDetailVerifyObj = digigoldGiftingHelper.verifySenderDetailsWithFormData(digigoldGiftSenderDetails, sanitizedFormData);
                    if (senderDetailVerifyObj.isValid) {
                        sendVerifyResponse.success = true;
                        // Security Enhancement: Sanitize receiver details
                        sendVerifyResponse.digigoldGiftReceiverDetails = {
                            receiverSafeGoldUserID: sanitizeInput(digigoldGiftReceiverDetails.receiverSafeGoldUserID),
                            receiverCustomerNo: sanitizeInput(digigoldGiftReceiverDetails.receiverCustomerNo),
                            receiverFirstName: sanitizeInput(digigoldGiftReceiverDetails.receiverFirstName)
                        };
                    } else {
                        sendVerifyResponse.errorMessage = getGenericErrorMessage('validation');
                    }
                } else {
                    // Security Enhancement: Sanitize messaging data
                    var attributesData = {
                        CAMPAIGN_TYPE: 'TRANSACTIONAL',
                        SendersEmailAddress: sanitizeInput(currentCustomerProfile.email),
                        ReceiversEmailAddress: sanitizedFormData.receivers_email_address,
                        Sender_Name: sanitizeInput(currentCustomerProfile.firstName),
                        Receiver_Name: sanitizedFormData.receiver_first_name || '',
                        SendersContactKey: sanitizeInput(currentCustomerProfile.phoneMobile),
                        ReceiversContactKey: sanitizedFormData.receivers_phone_number
                    };
                    digigoldGiftingMessagingHelper.sendGiftUnRegisterCommunication(attributesData);
                    sendVerifyResponse.receiverNotRegistered = true;
                    sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.receiver.not.registered', 'digigoldgifting', null);
                    sendVerifyResponse.taxErrorMessage = Resource.msg('digigold.gift.receiver.not.registered.tax.info', 'digigoldgifting', null);
                }
            } else {
                sendVerifyResponse.errorMessage = getGenericErrorMessage('validation');
            }
        }
    } catch (error) {
        // Security Enhancement: Generic error handling
        console.error('SendVerify error:', error);
        sendVerifyResponse.errorMessage = getGenericErrorMessage('general');
    }

    res.json(sendVerifyResponse);
    next();
});

server.post('SendConfirm', function (req, res, next) {
    // Security Enhancement: Consistent feature flag checking
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.json({
            success: false,
            errorMessage: getGenericErrorMessage('authorization')
        });
        return next();
    }
    
    var canonicalURL = URLUtils.abs('DigigoldGifting-SendConfirm');
    var metadata = { title: Resource.msg('digigold.page.title', 'digigold', null) };
    var pageAttribute = Resource.msg('digigold.gift.send.gift.page.attribute', 'digigoldgifting', null);

    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var formData = req.form;
    var sendConfirmResponse = {
        success: false
    };

    try {
        if (!isCurrentCustomerAuthenticated) {
            sendConfirmResponse.errorMessage = getGenericErrorMessage('authentication');
            res.json(sendConfirmResponse);
            return next();
        }

        var currentCustomerProfile = currentCustomerRaw.profile;

        // Security Enhancement: Input validation
        if (!formData || !formData.receivers_phone_number || !formData.digigold_gift_amount || !formData.digigold_sell_price) {
            sendConfirmResponse.errorMessage = getGenericErrorMessage('validation');
            res.json(sendConfirmResponse);
            return next();
        }

        // Security Enhancement: Validate and sanitize form data
        var validationResult = validateFormData(formData);
        if (!validationResult.isValid) {
            sendConfirmResponse.errorMessage = getGenericErrorMessage('validation');
            res.json(sendConfirmResponse);
            return next();
        }

        // Sanitize form data
        var sanitizedFormData = {
            receivers_phone_number: sanitizeInput(formData.receivers_phone_number),
            digigold_gift_amount: sanitizeInput(formData.digigold_gift_amount),
            digigold_sell_price: sanitizeInput(formData.digigold_sell_price),
            receivers_email_address: sanitizeInput(formData.receivers_email_address),
            receiver_first_name: sanitizeInput(formData.receiver_first_name),
            receiverSafeGoldUserID: sanitizeInput(formData.receiverSafeGoldUserID),
            receiverCustomerNo: sanitizeInput(formData.receiverCustomerNo),
            receiverFirstName: sanitizeInput(formData.receiverFirstName)
        };

        // Security Enhancement: Clear session cache
        clearSessionCache(req, 'DigiGoldService');

        var digigoldGiftSenderDetails = digigoldGiftingHelper.getDigigoldGiftSenderDetails(currentCustomerProfile);
        var senderDetailVerifyObj = digigoldGiftingHelper.verifySenderDetailsWithFormData(digigoldGiftSenderDetails, sanitizedFormData);
        
        if (senderDetailVerifyObj.isValid) {
            var giftTransactionObj = digigoldGiftingHelper.processGiftTransaction(digigoldGiftSenderDetails, sanitizedFormData);
            
            if (giftTransactionObj.success) {
                sendConfirmResponse.success = true;
                sendConfirmResponse.transactionId = sanitizeInput(giftTransactionObj.transactionId);
                
                // Send notification if enabled
                if (DIGIGOLD_GIFT_NOTIFICATION_ENABLED) {
                    var notificationData = {
                        senderName: sanitizeInput(currentCustomerProfile.firstName),
                        receiverName: sanitizedFormData.receiverFirstName,
                        amount: sanitizedFormData.digigold_gift_amount,
                        receiverPhone: sanitizedFormData.receivers_phone_number
                    };
                    digigoldGiftingMessagingHelper.sendGiftNotification(notificationData);
                }
            } else {
                sendConfirmResponse.errorMessage = getGenericErrorMessage('general');
            }
        } else {
            sendConfirmResponse.errorMessage = getGenericErrorMessage('validation');
        }
    } catch (error) {
        // Security Enhancement: Generic error handling
        console.error('SendConfirm error:', error);
        sendConfirmResponse.errorMessage = getGenericErrorMessage('general');
    }

    res.json(sendConfirmResponse);
    next();
});

// Additional routes would follow the same security patterns...

module.exports = server.exports();