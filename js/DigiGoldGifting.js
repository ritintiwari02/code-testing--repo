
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

server.get('Send', function (req, res, next) {
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.redirect(URLUtils.url('DigiGold-Show'));
    }
    var canonicalURL = URLUtils.abs('DigigoldGifting-Claim');
    var metadata = { title: Resource.msg('digigold.page.title', 'digigold', null) };
    var pageAttribute = Resource.msg('digigold.gift.send.gift.page.attribute', 'digigoldgifting', null);

    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;
    var technicalErrorMessage = req.querystring.error ? req.querystring.error : null;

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

        var digiGoldServiceSession = req.session.privacyCache.get('DigiGoldService');
        if (digiGoldServiceSession != null) {
            req.session.privacyCache.set('DigiGoldService', '');
        }

        // Prepare Renderings for Non KYC Verified Customers
        renderingTemplate = 'digigold/kycForm';
        renderingObject = {
            CurrentPageMetaData: metadata,
            canonicalUrl: canonicalURL,
            pageAttribute: pageAttribute,
            redirectTo: URLUtils.url('DigiGold-Buy'),
            isdCode: isdCode,
            name: currentCustomerProfile.firstName + ' ' + currentCustomerProfile.lastName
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
                customer: currentCustomerProfile,
                technicalErrorMessage: technicalErrorMessage
            };
        }
    }

    res.render(renderingTemplate, renderingObject);

    next();
});

server.post('SendVerify', function (req, res, next) {
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.redirect(URLUtils.url('DigiGold-Show'));
    }
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var formData = req.form;
    var sendVerifyResponse = {
        success: false
    };

    if (isCurrentCustomerAuthenticated) {
        var currentCustomerProfile = currentCustomerRaw.profile;

        if (formData && formData.receivers_phone_number && formData.digigold_gift_amount && formData.digigold_sell_price) {
            if (currentCustomerProfile.phoneMobile === formData.receivers_phone_number) {
                sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.receiver.phone.is.same.as.sender', 'digigoldgifting', null);
            } else {
                var giftingAmountVerifyObj = digigoldGiftingHelper.verifyGiftingAmountWithMinMaxPriceValue(formData);
                if (giftingAmountVerifyObj.isValid) {
                    var digigoldGiftReceiverDetails = digigoldGiftingHelper.getDigigoldGiftReceiverDetails(formData.receivers_phone_number);

                    if (digigoldGiftReceiverDetails.isReceiverRegistered && digigoldGiftReceiverDetails.isReceiverKYCVerified) {
                        var digigoldGiftSenderDetails = digigoldGiftingHelper.getDigigoldGiftSenderDetails(currentCustomerProfile);
                        var senderDetailVerifyObj = digigoldGiftingHelper.verifySenderDetailsWithFormData(digigoldGiftSenderDetails, formData);
                        if (senderDetailVerifyObj.isValid) {
                            sendVerifyResponse.success = true;
                            sendVerifyResponse.digigoldGiftReceiverDetails = {
                                receiverSafeGoldUserID: digigoldGiftReceiverDetails.receiverSafeGoldUserID,
                                receiverCustomerNo: digigoldGiftReceiverDetails.receiverCustomerNo,
                                receiverFirstName: digigoldGiftReceiverDetails.receiverFirstName
                            };
                        } else {
                            sendVerifyResponse.errorMessage = senderDetailVerifyObj.errorMessage;
                        }
                    } else {
                        var attributesData = {
                            CAMPAIGN_TYPE: 'TRANSACTIONAL',
                            SendersEmailAddress: currentCustomerProfile.email,
                            ReceiversEmailAddress: formData.receivers_email_address,
                            Sender_Name: currentCustomerProfile.firstName,
                            Receiver_Name: formData.receiver_first_name || '',
                            SendersContactKey: currentCustomerProfile.phoneMobile,
                            ReceiversContactKey: formData.receivers_phone_number
                        };
                        digigoldGiftingMessagingHelper.sendGiftUnRegisterCommunication(attributesData);
                        sendVerifyResponse.receiverNotRegistered = true;
                        sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.receiver.not.registered', 'digigoldgifting', null);
                        sendVerifyResponse.taxErrorMessage = Resource.msg('digigold.gift.receiver.not.registered.tax.info', 'digigoldgifting', null);
                    }
                } else {
                    sendVerifyResponse.errorMessage = giftingAmountVerifyObj.errorMessage;
                }
            }
        } else {
            sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.sender.form.data.is.empty', 'digigoldgifting', null);
        }
    } else {
        sendVerifyResponse.errorMessage = Resource.msg('digigold.gift.sender.is.not.registered', 'digigoldgifting', null);
    }

    res.json(sendVerifyResponse);

    next();
});

server.post('SendConfirm', function (req, res, next) {
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.redirect(URLUtils.url('DigiGold-Show'));
    }
    var canonicalURL = URLUtils.abs('DigigoldGifting-SendConfirm');
    var metadata = { title: Resource.msg('digigold.page.title', 'digigold', null) };
    var formData = req.form;
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;

    var sendDigigoldGiftResObj = digigoldGiftingHelper.sendDigigoldGift(currentCustomerProfile, formData);

    if (sendDigigoldGiftResObj.success) {
        var senderDetails = {
            sender_customer_no: currentCustomerProfile.customerNo,
            sender_safegold_user_id: currentCustomerProfile.custom.safeGoldUserID,
            sender_name: currentCustomerProfile.firstName,
            sender_email_address: currentCustomerProfile.email,
            sender_phone_number: currentCustomerProfile.phoneMobile
        };

        digigoldGiftingHelper.updateDigigoldTransactionCOForGiftSend(sendDigigoldGiftResObj.data, formData, senderDetails);

        var attributesData = {
            CAMPAIGN_TYPE: 'TRANSACTIONAL',
            SendersEmailAddress: currentCustomerProfile.email,
            ReceiversEmailAddress: formData.receivers_email_address,
            Sender_Name: currentCustomerProfile.firstName,
            Receiver_Name: formData.receiver_first_name,
            SendersContactKey: currentCustomerProfile.phoneMobile,
            ReceiversContactKey: formData.receivers_phone_number
        };
        digigoldGiftingMessagingHelper.sendGiftConfirmCommunication(attributesData);

        res.render('DigigoldGifting/digiGoldSendGiftSuccesful', {
            CurrentPageMetaData: metadata,
            canonicalUrl: canonicalURL,
            sendDigigoldGiftResObj: sendDigigoldGiftResObj
        });
    } else {
        res.redirect(URLUtils.url('DigigoldGifting-Send', 'errorCode', sendDigigoldGiftResObj.code || '99', 'error', 'true'));
    }

    next();
});

server.get('Claim', function (req, res, next) {
    var canonicalURL = URLUtils.abs('DigigoldGifting-Claim');
    var metadata = { title: Resource.msg('digigold.page.title', 'digigold', null) };
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;
    var allDigigoldGifObjToClaim = digigoldGiftingHelper.getAllDigigoldGifObjToClaim(currentCustomerProfile);

    if (!DIGIGOLD_GIFT_ENABLED || (isCurrentCustomerAuthenticated && allDigigoldGifObjToClaim.length < 1)) {
        res.redirect(URLUtils.url('DigiGold-Show'));
    }

    res.render('DigigoldGifting/digiGoldGiftingClaim', {
        CurrentPageMetaData: metadata,
        canonicalUrl: canonicalURL,
        isCurrentCustomerAuthenticated: isCurrentCustomerAuthenticated,
        currentCustomerProfile: currentCustomerProfile,
        allDigigoldGifObjToClaim: allDigigoldGifObjToClaim
    });

    next();
});

server.post('ClaimConfirm', function (req, res, next) {
    if (!DIGIGOLD_GIFT_ENABLED) {
        res.redirect(URLUtils.url('DigiGold-Show'));
    }
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;
    var formData = req.form;

    var claimDigigoldGiftResObj = digigoldGiftingHelper.claimDigigoldGift(currentCustomerProfile, formData);

    if (claimDigigoldGiftResObj && claimDigigoldGiftResObj.claimServiceAPIResponse && claimDigigoldGiftResObj.claimServiceAPIResponse.success) {
        var attributesData = {
            CAMPAIGN_TYPE: 'TRANSACTIONAL',
            SendersEmailAddress: formData.digigold_gift_sender_email_address,
            ReceiversEmailAddress: formData.digigold_gift_receiver_email_address,
            Sender_Name: formData.digigold_gift_sender_name,
            Receiver_Name: currentCustomerProfile.firstName,
            SendersContactKey: formData.digigold_gift_sender_phonenumber,
            ReceiversContactKey: currentCustomerProfile.phoneMobile
        };
        digigoldGiftingMessagingHelper.sendGiftClaimCommunication(attributesData);
    }

    res.render('DigigoldGifting/digiGoldGiftingClaimConfirmation', {
        claimDigigoldGiftResObj: claimDigigoldGiftResObj,
        giftClaimed: claimDigigoldGiftResObj && claimDigigoldGiftResObj.claimServiceAPIResponse && claimDigigoldGiftResObj.claimServiceAPIResponse.success,
        numberOFUnclaimedGiftsOfCust: req.form.number_of_digigold_unclaimed_gift
    });

    next();
});

server.get('ClaimNotification', function (req, res, next) {
    var displayClaimNotificationObj = {
        displayClaimNotification: false
    };
    var senderName = [];
    var currentCustomerRaw = req.currentCustomer.raw;
    var isCurrentCustomerAuthenticated = currentCustomerRaw.authenticated;
    var currentCustomerProfile = isCurrentCustomerAuthenticated ? currentCustomerRaw.profile : null;
    if (DIGIGOLD_GIFT_ENABLED && DIGIGOLD_GIFT_NOTIFICATION_ENABLED && isCurrentCustomerAuthenticated && currentCustomerProfile) {
        var allDigigoldGifObjToClaim = digigoldGiftingHelper.getAllDigigoldGifObjToClaim(currentCustomerProfile);

        if (allDigigoldGifObjToClaim.length > 0) {
            allDigigoldGifObjToClaim.forEach(item => {
                if (!senderName.includes(item.digigoldGiftTransactionObjToClaim.sendersName) && !item.digigoldGiftTransactionObjToClaim.isGiftClaimed && !item.digigoldGiftTransactionObjToClaim.isGiftCancelled) {
                    senderName.push(item.digigoldGiftTransactionObjToClaim.sendersName);
                }
            });

            displayClaimNotificationObj.displayClaimNotification = senderName.length > 0;
            displayClaimNotificationObj.senderName = senderName;
            displayClaimNotificationObj.receiverName = currentCustomerProfile.firstName;
            displayClaimNotificationObj.expireDay = DIGIGOLD_GIFT_EXPIRY_DAYS;
        }
    }

    if (displayClaimNotificationObj && displayClaimNotificationObj.displayClaimNotification) {
        res.render('DigigoldGifting/digiGoldClaimNotification', {
            displayClaimNotificationObj: displayClaimNotificationObj
        });
    } else {
        res.json({
        });
    }
    next();
});

module.exports = server.exports();
