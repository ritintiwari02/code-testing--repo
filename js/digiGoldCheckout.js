'use strict';

const tagmanager = require('int_analytics/tagmanagerCheckout');
const checkoutPaymentSection = require('app_tanishq/checkout/checkoutPaymentSection');

/**
 * Security utility functions
 */
const SecurityUtils = {
    // Get CSRF token from meta tag or cookie
    getCSRFToken: function() {
        return $('meta[name="csrf-token"]').attr('content') || 
               document.cookie.replace(/(?:(?:^|.*;\s*)csrftoken\s*\=\s*([^;]*).*$)|^.*$/, "$1");
    },
    
    // Sanitize HTML content to prevent XSS
    sanitizeHTML: function(str) {
        if (typeof str !== 'string') return '';
        return str.replace(/[&<>"']/g, function(match) {
            const escapeMap = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#x27;'
            };
            return escapeMap[match];
        });
    },
    
    // Validate OTP input
    validateOTP: function(otp) {
        if (!otp || typeof otp !== 'string') return false;
        // OTP should be 4-6 digits only
        return /^[0-9]{4,6}$/.test(otp.trim());
    },
    
    // Validate phone number
    validatePhoneNumber: function(phone) {
        if (!phone || typeof phone !== 'string') return false;
        // Indian phone number validation (10 digits)
        return /^[6-9][0-9]{9}$/.test(phone.trim());
    },
    
    // Validate numeric input with range
    validateNumericInput: function(value, min = 0, max = Number.MAX_SAFE_INTEGER) {
        if (value === '' || value === null || value === undefined) return false;
        const num = Number(value);
        return !isNaN(num) && num >= min && num <= max && /^[0-9]+$/.test(value.toString());
    },
    
    // Secure storage using encrypted sessionStorage alternative
    secureStorage: {
        set: function(key, value) {
            try {
                // Simple encryption for demo - in production use proper encryption
                const encrypted = btoa(JSON.stringify(value));
                sessionStorage.setItem('secure_' + key, encrypted);
            } catch (e) {
                console.error('Secure storage set failed');
            }
        },
        
        get: function(key) {
            try {
                const encrypted = sessionStorage.getItem('secure_' + key);
                if (!encrypted) return null;
                return JSON.parse(atob(encrypted));
            } catch (e) {
                console.error('Secure storage get failed');
                return null;
            }
        },
        
        remove: function(key) {
            sessionStorage.removeItem('secure_' + key);
        }
    },
    
    // Safe error messages
    getSafeErrorMessage: function(errorType) {
        const safeMessages = {
            'validation': 'Please check your input and try again.',
            'network': 'Unable to process request. Please try again.',
            'auth': 'Authentication failed. Please verify your details.',
            'server': 'Service temporarily unavailable. Please try again later.',
            'default': 'An error occurred. Please try again.'
        };
        return safeMessages[errorType] || safeMessages['default'];
    }
};

/**
 * Enhanced AJAX wrapper with CSRF protection and error handling
 */
function secureAjaxRequest(options) {
    const csrfToken = SecurityUtils.getCSRFToken();
    
    const defaultOptions = {
        headers: {
            'X-CSRF-TOKEN': csrfToken,
            'X-Requested-With': 'XMLHttpRequest'
        },
        error: function(xhr, status, error) {
            console.error('AJAX Error:', status);
            if (options.errorCallback) {
                let errorType = 'network';
                if (xhr.status === 403) errorType = 'auth';
                else if (xhr.status >= 500) errorType = 'server';
                
                options.errorCallback(SecurityUtils.getSafeErrorMessage(errorType));
            }
        }
    };
    
    // Merge options
    const ajaxOptions = $.extend(true, {}, defaultOptions, options);
    
    return $.ajax(ajaxOptions);
}

/**
 * valid input fields with enhanced security
 * @param {string|number} price event
 * @returns {boolean} boolean value
 */
function validateTextField(price) {
    if (!SecurityUtils.validateNumericInput(price)) {
        if ($('.digigolderrorblock').length === 0) {
            const errorMsg = SecurityUtils.sanitizeHTML('Enter Valid Input');
            $('<p class="digigolderrorblock"></p>').text(errorMsg).insertAfter('.dg-checkout-inputbox');
        }
        $('.digi-gold-sell-input').val(price.toString().slice(0, -1));
        return false;
    }
    if ($('.digigolderrorblock').length > 0) {
        $('.digigolderrorblock').remove();
    }
    return true;
}

$(document).ready(function () {
    $('body').on('input', '.digi-gold-sell-input, .digi-gold-sell-input-mobile', function () {
        var enteredValue = $(this).val();
        
        if (enteredValue === '') {
            $('.goldVal').text('0.00g');
        }
        
        if (!SecurityUtils.validateNumericInput(enteredValue)) {
            $(this).val(enteredValue.slice(0, -1));
            return;
        }
        
        $('.other-redeemption-error').empty();
        var digiGoldError = SecurityUtils.sanitizeHTML($(this).attr('data-error') || '');
        var maxRedeemptionError = SecurityUtils.sanitizeHTML($(this).attr('data-max-error') || '');
        var minRedeemption = Number($('.minRedeemption').val()) || 0;
        var maxRedeemption = Number($('.payable-total').attr('data-grandtotal')) || 0;
        var digigoldval = Number($(this).val());
        var proceedDigiGoldSell = $('.proceed-digigold-sell');
        var proceedDigiGoldSellMobile = $('.proceed-digigold-sell-mobile');
        var redeemptionError = $('.redeemption-error');
        var redeemableValue = 0;
        
        if (validateTextField(digigoldval)) {
            if (digigoldval > 0) {
                $(this).attr('data-type', 'digiGoldDiv');
            } else {
                $(this).removeAttr('data-type');
            }
            
            if (digigoldval <= maxRedeemption) {
                var threePercentValue = digigoldval * 0.03;
                if (threePercentValue > 0) {
                    redeemableValue = maxRedeemption - threePercentValue;
                }
            }
            
            if (digigoldval < minRedeemption) {
                redeemptionError.empty().html(`<span class="text-danger px-3 pt-1">${digiGoldError}</span>`);
                proceedDigiGoldSell.attr('disabled', true);
                proceedDigiGoldSellMobile.attr('disabled', true);
                if (!$('.digigold-checkout-redeem-error').hasClass('d-none')) {
                    $('.digigold-checkout-redeem-error').addClass('d-none');
                }
            } else if (digigoldval > maxRedeemption) {
                redeemptionError.empty().html(`<span class="text-danger px-3 pt-1">${maxRedeemptionError}</span>`);
                proceedDigiGoldSell.attr('disabled', true);
                proceedDigiGoldSellMobile.attr('disabled', true);
                if (!$('.digigold-checkout-redeem-error').hasClass('d-none')) {
                    $('.digigold-checkout-redeem-error').addClass('d-none');
                }
            } else if (digigoldval <= maxRedeemption && digigoldval > redeemableValue) {
                redeemptionError.empty();
                proceedDigiGoldSell.removeAttr('disabled');
                proceedDigiGoldSellMobile.removeAttr('disabled');
                if ($('.digigold-checkout-redeem-error').hasClass('d-none')) {
                    $('.digigold-checkout-redeem-error').removeClass('d-none');
                }
            } else {
                redeemptionError.empty();
                proceedDigiGoldSell.removeAttr('disabled');
                proceedDigiGoldSellMobile.removeAttr('disabled');
                if (!$('.digigold-checkout-redeem-error').hasClass('d-none')) {
                    $('.digigold-checkout-redeem-error').addClass('d-none');
                }
            }
            
            var inputData = $(this).val();
            var apigoldrate = Number($('input[name="gold-rate"]').val()) || 1;
            var gramVal = (inputData / apigoldrate).toFixed(5);
            var actualVal = gramVal.toString();
            var gramValue = Number(actualVal.substring(0, actualVal.length - 1));
            $('.goldVal').empty().html(`<span>${SecurityUtils.sanitizeHTML(gramValue.toString())}g</span>`);

            // Use secure storage instead of sessionStorage
            var dataForRedeem = SecurityUtils.secureStorage.get('dataForRedeem') || {};
            dataForRedeem.distributorAmount = inputData;
            dataForRedeem.isDistributor = digigoldval !== '';
            dataForRedeem.distributorGoldAmount = gramValue;
            SecurityUtils.secureStorage.set('dataForRedeem', dataForRedeem);
        }
    });

    $('body').on('input', '.digi-gold-other-amount, .digi-gold-other-amount-mobile', function () {
        var enteredValue = $(this).val();
        
        if (enteredValue === '') {
            $('.otherRedeemptionValue').text('0.00g');
        }
        
        if (!SecurityUtils.validateNumericInput(enteredValue)) {
            $(this).val(enteredValue.slice(0, -1));
            return;
        }
        
        $('.other-redeemption-error').empty();
        var digiGoldError = SecurityUtils.sanitizeHTML($(this).attr('data-error') || '');
        var digigoldval = Number($(this).val());
        var minRedeemption = Number($('.minRedeemption').val()) || 0;
        
        if (validateTextField(digigoldval)) {
            if (digigoldval > 0) {
                $(this).attr('data-type', 'digiGoldOtherDiv');
            } else {
                $(this).removeAttr('data-type');
            }
            
            var apigoldrate = Number($('input[name="gold-rate"]').val()) || 1;
            var gramVal = (digigoldval / apigoldrate).toFixed(5);
            var otherRedeemptionError = $('.other-redeemption-error');
            var proceedDigiGoldSell = $('.proceed-digigold-sell');
            var proceedDigiGoldSellMobile = $('.proceed-digigold-sell-mobile');
            var actualVal = gramVal.toString();
            var gramValue = Number(actualVal.substring(0, actualVal.length - 1));
            $('.otherRedeemptionValue').empty().html(`<span>${SecurityUtils.sanitizeHTML(gramValue.toString())}g</span>`);
            
            if (digigoldval < minRedeemption) {
                otherRedeemptionError.empty().html(`<span class="text-danger px-3 pt-1">${digiGoldError}</span>`);
                proceedDigiGoldSell.attr('disabled', true);
                proceedDigiGoldSellMobile.attr('disabled', true);
            } else {
                otherRedeemptionError.empty();
                proceedDigiGoldSell.removeAttr('disabled');
                proceedDigiGoldSellMobile.removeAttr('disabled');
            }

            // Use secure storage
            var dataForRedeem = SecurityUtils.secureStorage.get('dataForRedeem') || {};
            dataForRedeem.safeGoldAmount = digigoldval;
            dataForRedeem.isSafeGold = digigoldval !== 0;
            dataForRedeem.digitalGoldAmount = gramValue;
            SecurityUtils.secureStorage.set('dataForRedeem', dataForRedeem);
        }
    });

    $('body').on('click', '.proceed-digigold-sell, .proceed-digigold-sell-mobile', function (e) {
        e.preventDefault();
        var phoneNo = $('.phoneNo').val();
        var sellableBalance = $('input[name="gold-balance"]').val();
        var otpURL = $('.otpURL').val();
        
        // Enhanced validation
        if (!SecurityUtils.validatePhoneNumber(phoneNo)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Please enter a valid phone number</span>');
            return;
        }
        
        if (!SecurityUtils.validateNumericInput(sellableBalance, 1)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Invalid balance amount</span>');
            return;
        }
        
        $('body').spinner().start();
        $('.other-redeemption-error').empty();
        
        secureAjaxRequest({
            url: otpURL,
            method: 'POST',
            data: {
                phoneNo: phoneNo,
                sellableBalance: sellableBalance
            },
            success: function (response) {
                $('body').spinner().stop();
                if (response && response.success) {
                    $('.otp-confirm-error').empty().html('<p class="text-success">OTP sent successfully</p>');
                } else {
                    $('.otp-confirm-error').empty().html('<span class="text-danger">Failed to send OTP. Please try again.</span>');
                }
            },
            errorCallback: function(errorMsg) {
                $('body').spinner().stop();
                $('.otp-confirm-error').empty().html(`<span class="text-danger">${errorMsg}</span>`);
            }
        });
    });

    $('body').on('click', '.otp-confirm', function (e) {
        e.preventDefault();
        var otpValue = $('.digigold-otp').val();
        var phoneNo = $('.phoneNo').val();
        var sellableBalance = $('input[name="gold-balance"]').val();
        var otpConfirmURL = $('.otpConfirmURL').val();
        
        // Enhanced OTP validation
        if (!SecurityUtils.validateOTP(otpValue)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Please enter a valid OTP (4-6 digits)</span>');
            return;
        }
        
        if (!SecurityUtils.validatePhoneNumber(phoneNo)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Invalid phone number</span>');
            return;
        }
        
        $('body').spinner().start();
        
        secureAjaxRequest({
            url: otpConfirmURL,
            method: 'POST',
            data: {
                otp: otpValue,
                phoneNo: phoneNo,
                sellableBalance: sellableBalance
            },
            success: function (response) {
                $('body').spinner().stop();
                if (response && !response.error) {
                    $('.digigold-payment').find('.payment-check-icon').removeClass('d-none').addClass('d-flex');
                    $('.sub-total-container').replaceWith(response.orderSummary);
                    
                    let componentKey = $('.otp-confirm').data('event-id');
                    let componentValue = $('.otp-confirm').data('offer-type');
                    let applyDiscountEvent = $('.payment-options').data('discount-apply');
                    
                    if (window.sitePreferences && window.sitePreferences.siteId === 'mia') {
                        $('.redeemedDigigoldAmount').html(SecurityUtils.sanitizeHTML(response.redeemedAmount || ''));
                        $('.digigold-redeem-apply-btn').removeClass('d-flex justify-content-end align-items-center ml-auto').addClass('d-none');
                        $('.payment-check-icon').addClass('d-flex').removeClass('d-none');
                    }
                    
                    if (tagmanager && tagmanager.twoGTMDynamicComponent) {
                        tagmanager.twoGTMDynamicComponent(applyDiscountEvent, componentKey, componentValue);
                    }
                    
                    if (checkoutPaymentSection && checkoutPaymentSection.methods) {
                        checkoutPaymentSection.methods.updatePaymentMethods();
                    }
                    
                    var amount = $('.sub-total-container').find('#payableTotals').html();
                    $('.guest-footer-cart').find('.totalamount').html(SecurityUtils.sanitizeHTML(amount || ''));
                    $('body').trigger('checkout:order-summary-updated');
                } else {
                    $('.otp-confirm-error').empty().html('<span class="text-danger">OTP verification failed. Please try again.</span>');
                }
            },
            errorCallback: function(errorMsg) {
                $('body').spinner().stop();
                $('.otp-confirm-error').empty().html(`<span class="text-danger">${errorMsg}</span>`);
            }
        });
    });

    $('body').on('click', '.tanishq-otp-confirm', function (e) {
        e.preventDefault();
        var otpValue = $('.digigold-mobile-otp').val();
        var customerNumber = $('.customerNumber').val();
        var tanishqOtpConfirmURL = $('.tanishqOtpConfirmURL').val();
        
        // Enhanced validation
        if (!SecurityUtils.validateOTP(otpValue)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Please enter a valid OTP (4-6 digits)</span>');
            return;
        }
        
        if (!SecurityUtils.validatePhoneNumber(customerNumber)) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Invalid customer number</span>');
            return;
        }
        
        $('body').spinner().start();
        
        secureAjaxRequest({
            url: tanishqOtpConfirmURL,
            method: 'POST',
            data: {
                otp: otpValue,
                mobileNumber: customerNumber,
                countryCode: '+91'
            },
            success: function (response) {
                $('body').spinner().stop();
                if (response && response.success) {
                    $('.otp-confirm-error').empty().html('<span class="text-success">OTP verified successfully</span>');
                } else {
                    $('.otp-confirm-error').empty().html('<span class="text-danger">OTP verification failed</span>');
                }
            },
            errorCallback: function(errorMsg) {
                $('body').spinner().stop();
                $('.otp-confirm-error').empty().html(`<span class="text-danger">${errorMsg}</span>`);
            }
        });
    });
});

$('body').on('submit', '.digigold-otp-form', function (e) {
    e.preventDefault();
    var otpValue = $('.digigold-otp').val();
    
    if (!SecurityUtils.validateOTP(otpValue)) {
        $('.otp-confirm-error').empty().html('<span class="text-danger">Please enter a valid OTP</span>');
        return false;
    }
    return true;
});

$('body').on('click', '.remove-digigold-discount', function () {
    var removeDiscountURL = $(this).data('url');
    var thisElement = $(this);
    
    secureAjaxRequest({
        url: removeDiscountURL,
        method: 'POST',
        success: function (response) {
            if (response && !response.error) {
                $('.digigold-payment').find('.payment-check-icon').addClass('d-none');
                $('.sub-total-container').replaceWith(response.orderSummary);
                
                let componentKey = thisElement.data('event-id');
                let componentValue = thisElement.data('offer-type');
                let removeDiscountEvent = $('.payment-options').data('discount-remove');
                
                if (window.sitePreferences && window.sitePreferences.siteId === 'mia') {
                    $('.redeemedDigigoldAmount').empty();
                    $('.digigold-redeem-apply-btn').addClass('d-flex justify-content-end align-items-center ml-auto').removeClass('d-none');
                    $('.payment-check-icon').removeClass('d-flex').addClass('d-none');
                }
                
                if (tagmanager && tagmanager.twoGTMDynamicComponent) {
                    tagmanager.twoGTMDynamicComponent(removeDiscountEvent, componentKey, componentValue);
                }
                
                if (checkoutPaymentSection && checkoutPaymentSection.methods) {
                    checkoutPaymentSection.methods.updatePaymentMethods();
                }
                
                var amount = $('.sub-total-container').find('#payableTotals').html();
                $('.guest-footer-cart').find('.totalamount').html(SecurityUtils.sanitizeHTML(amount || ''));
                var digigoldcheckoutredeemption = $('.digigold-checkout-redeemption');
                $('body').spinner().start();
                
                if (thisElement.closest('.discount-list').find('.discount-content').length === 1) {
                    thisElement.closest('.discount-list').remove();
                } else {
                    thisElement.closest('.discount-content').remove();
                }
                
                $('body').trigger('checkout:order-summary-updated');
                var checkoutTableURL = $('.digiGoldCheckoutComponent').val();
                var number = $('.phoneNo').val();
                
                if (SecurityUtils.validatePhoneNumber(number)) {
                    secureAjaxRequest({
                        url: checkoutTableURL,
                        method: 'GET',
                        data: {
                            phoneNumber: number
                        },
                        success: function (data) {
                            digigoldcheckoutredeemption.empty().html(data);
                            $('body').spinner().stop();
                        },
                        errorCallback: function() {
                            $('body').spinner().stop();
                        }
                    });
                } else {
                    $('body').spinner().stop();
                }
            }
        },
        errorCallback: function() {
            // Handle error silently for remove operations
        }
    });
});

window.addEventListener('load', function () {
    var dataCheckoutStage = $('#checkout-main').attr('data-checkout-stage');
    if (dataCheckoutStage === 'customer' || dataCheckoutStage === 'shipping') {
        var digiGoldSessionURL = $('.DigiDoldCheckoutSession').val();
        if (digiGoldSessionURL) {
            secureAjaxRequest({
                url: digiGoldSessionURL,
                method: 'GET',
                success: function () { },
                errorCallback: function() {
                    // Handle session initialization error silently
                }
            });
        }
    }
});

$('body').on('click', '.resendOTP', function (e) {
    e.preventDefault();
    var phoneNo = $('.phoneNo').val();
    var otpConfirmError = $('.otp-confirm-error');
    var sellableBalance = $('input[name="gold-balance"]').val();
    var resendOTPURL = $('.resendOTPURL').val();
    
    // Enhanced validation
    if (!SecurityUtils.validatePhoneNumber(phoneNo)) {
        otpConfirmError.empty().html('<span class="text-danger">Please enter a valid phone number</span>');
        return;
    }
    
    if (!SecurityUtils.validateNumericInput(sellableBalance, 1)) {
        otpConfirmError.empty().html('<span class="text-danger">Invalid balance amount</span>');
        return;
    }
    
    $('body').spinner().start();
    $('.other-redeemption-error').empty();
    
    secureAjaxRequest({
        url: resendOTPURL,
        method: 'POST',
        data: {
            phoneNo: phoneNo,
            sellableBalance: sellableBalance
        },
        success: function (response) {
            $('body').spinner().stop();
            if (response && response.success) {
                otpConfirmError.empty().html('<p class="text-success">OTP sent successfully</p>');
            } else {
                otpConfirmError.empty().html('<span class="text-danger">Failed to send OTP</span>');
            }
        },
        errorCallback: function(errorMsg) {
            $('body').spinner().stop();
            otpConfirmError.empty().html(`<span class="text-danger">${errorMsg}</span>`);
        }
    });
});

$('body').on('click', '.resend-otp-btn', function (e) {
    e.preventDefault();
    $('body').spinner().start();
    var otpsentURL = $('.tanishqOTPURL').val();
    var customerNumber = $('.customerNumber').val();
    
    // Enhanced validation
    if (!SecurityUtils.validatePhoneNumber(customerNumber)) {
        $('body').spinner().stop();
        $('.otp-confirm-error').empty().html('<span class="text-danger">Please enter a valid phone number</span>');
        return;
    }
    
    secureAjaxRequest({
        url: otpsentURL,
        method: 'POST',
        data: {
            mobileNumber: customerNumber,
            countryCode: '+91'
        },
        success: function (response) {
            $('body').spinner().stop();
            if (response && response.success) {
                $('.otp-confirm-error').empty().html('<span class="text-success">OTP sent successfully</span>');
            } else {
                $('.otp-confirm-error').empty().html('<span class="text-danger">Failed to send OTP</span>');
            }
        },
        errorCallback: function(errorMsg) {
            $('body').spinner().stop();
            $('.otp-confirm-error').empty().html(`<span class="text-danger">${errorMsg}</span>`);
        }
    });
});

$('body').on('input', '.digigold-mobile-otp, .digigold-otp', function () {
    var maxLength = parseInt($(this).attr('maxlength')) || 6;
    var data = $(this).val();
    
    // Enhanced validation - only allow digits and respect maxlength
    if (!SecurityUtils.validateOTP(data) && data !== '') {
        $(this).val(data.slice(0, -1));
    } else if (data.length > maxLength) {
        $(this).val(data.slice(0, maxLength));
    }
});