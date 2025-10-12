'use strict';

const tagmanager = require('int_analytics/tagmanagerCheckout');
const checkoutPaymentSection = require('app_tanishq/checkout/checkoutPaymentSection');

/**
 * valid input fields
 * @param {Object} price event
 * @returns {boolean} boolean value
 */
function validateTextField(price) {
    const pattern = /^\d+$/;
    if (!pattern.test(price)) {
        if ($('.digigolderrorblock').length === 0) {
            $('<p class="digigolderrorblock">Enter Valid Input</p>').insertAfter('.dg-checkout-inputbox');
        }
        $('.digi-gold-sell-input').val(price.slice(0, -1));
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
        const pattern = /^\d+$/;
        if (enteredValue === '') {
            $('.goldVal').html('0.00g');
        }
        if (!pattern.test(enteredValue)) {
            $(this).val(enteredValue.slice(0, -1));
            return;
        }
        $('.other-redeemption-error').html('');
        var digiGoldError = $(this).attr('data-error');
        var maxRedeemptionError = $(this).attr('data-max-error');
        var minRedeemption = $('.minRedeemption').val();
        var maxRedeemption = $('.payable-total').attr('data-grandtotal');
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
            var apigoldrate = $('input[name="gold-rate"]').val();
            var gramVal = (inputData / apigoldrate).toFixed(5);
            var actualVal = gramVal.toString();
            var gramValue = Number(actualVal.substring(0, actualVal.length - 1));
            $('.goldVal').empty().html(`<span>${gramValue}g</span>`);

            var dataForRedeem;
            if (sessionStorage.getItem('dataForRedeem')) {
                dataForRedeem = JSON.parse(sessionStorage.getItem('dataForRedeem'));
            } else {
                dataForRedeem = {};
            }
            dataForRedeem.distributorAmount = inputData;
            if (digigoldval === '') {
                dataForRedeem.isDistributor = false;
            } else {
                dataForRedeem.isDistributor = true;
            }
            dataForRedeem.distributorGoldAmount = gramValue;
            sessionStorage.setItem('dataForRedeem', JSON.stringify(dataForRedeem));
        }
    });

    $('body').on('input', '.digi-gold-other-amount, .digi-gold-other-amount-mobile', function () {
        var enteredValue = $(this).val();
        const pattern = /^\d+$/;
        if (enteredValue === '') {
            $('.otherRedeemptionValue').html('0.00g');
        }
        if (!pattern.test(enteredValue)) {
            $(this).val(enteredValue.slice(0, -1));
            return;
        }
        $('.other-redeemption-error').html('');
        var digiGoldError = $(this).attr('data-error');
        var digigoldval = Number($(this).val());
        var minRedeemption = $('.minRedeemption').val();
        if (validateTextField(digigoldval)) {
            if (digigoldval > 0) {
                $(this).attr('data-type', 'digiGoldOtherDiv');
            } else {
                $(this).removeAttr('data-type');
            }
            var apigoldrate = $('input[name="gold-rate"]').val();
            var gramVal = (digigoldval / apigoldrate).toFixed(5);
            var otherRedeemptionError = $('.other-redeemption-error');
            var proceedDigiGoldSell = $('.proceed-digigold-sell');
            var proceedDigiGoldSellMobile = $('.proceed-digigold-sell-mobile');
            var actualVal = gramVal.toString();
            var gramValue = Number(actualVal.substring(0, actualVal.length - 1));
            $('.otherRedeemptionValue').empty().html(`<span>${gramValue}g</span>`);
            if (digigoldval < minRedeemption) {
                otherRedeemptionError.empty().html(`<span class="text-danger px-3 pt-1">${digiGoldError}</span>`);
                proceedDigiGoldSell.attr('disabled', true);
                proceedDigiGoldSellMobile.attr('disabled', true);
            } else {
                otherRedeemptionError.empty();
                proceedDigiGoldSell.removeAttr('disabled');
                proceedDigiGoldSellMobile.removeAttr('disabled');
            }

            var dataForRedeem;
            if (sessionStorage.getItem('dataForRedeem')) {
                dataForRedeem = JSON.parse(sessionStorage.getItem('dataForRedeem'));
            } else {
                dataForRedeem = {};
            }
            dataForRedeem.safeGoldAmount = digigoldval;
            if (digigoldval === 0) {
                dataForRedeem.isSafeGold = false;
            } else {
                dataForRedeem.isSafeGold = true;
            }
            dataForRedeem.digitalGoldAmount = gramValue;
            sessionStorage.setItem('dataForRedeem', JSON.stringify(dataForRedeem));
        }
    });

    $('body').on('click', '.proceed-digigold-sell', function (e) {
        $.spinner().start();
        e.preventDefault();
        var data = {};
        var otherredeemptionError = $('.other-redeemption-error');
        var redeemptionError = $('.redeemption-error');
        var apigoldrate = $('input[name="gold-rate"]').val();
        var digiGoldOtherRedeemption = Number($('.digiGoldOtherRedeemptionBalance').val());
        var sellableBalance = Number($('input[name="gold-balance"]').val());
        var otherGoldBalance = Number($('.digiGoldOtherRedeemptionBalance').val());
        var errorInsufficientBal = $('.insufficientBal').val();
        data.digiGoldBalance = sellableBalance;
        var gramValue;
        if (sellableBalance > 0) {
            if ($('.digi-gold-sell-input').attr('data-type', 'digiGoldDiv')) {
                var digiGoldAmount = Number($('.digi-gold-sell-input').val());
                var inputData = $('.digi-gold-sell-input').val();
                var gramVal = (inputData / apigoldrate).toFixed(5);
                var actualVal = gramVal.toString();
                gramValue = Number(actualVal.substring(0, actualVal.length - 1));
                if (sellableBalance > gramValue) {
                    data.digiGoldAmount = digiGoldAmount;
                    data.gramValue = gramValue;
                } else {
                    $.spinner().stop();
                    redeemptionError.html(`<span class="text-danger px-3 pt-1">${errorInsufficientBal}</span>`);
                    return false;
                }
            }
        }
        if (otherGoldBalance > 0) {
            if ($('.digi-gold-other-amount').attr('data-type', 'digiGoldOtherDiv')) {
                var digigoldval = Number($('.digi-gold-other-amount').val());
                var othergramVal = (digigoldval / apigoldrate).toFixed(5);
                var otheractualVal = othergramVal.toString();
                var othergramValue = Number(otheractualVal.substring(0, otheractualVal.length - 1));
                if (digiGoldOtherRedeemption > othergramValue) {
                    data.otherDigiGoldAmount = digigoldval;
                    data.otherDigiGoldGramValue = othergramValue;
                } else {
                    $.spinner().stop();
                    otherredeemptionError.html(`<span class="text-danger px-3 pt-1">${errorInsufficientBal}</span>`);
                    return false;
                }
            }
        }
        $.ajax({
            url: $('.digiGoldSellRateURL').val(),
            method: 'post',
            data: {
                digiGoldCheckout: JSON.stringify(data)
            },
            success: function (response) {
                if (response.success) {
                    var digiGoldCheckoutObj = response.digiGoldCheckoutObj;
                    $.ajax({
                        url: $('.digiGoldCheckoutComponent').val(),
                        method: 'get',
                        data: {
                            digiGoldCheckoutObj: digiGoldCheckoutObj
                        },
                        success: function (resp) {
                            $('.digigold-checkout-redeemption').empty().html(resp);
                            $.spinner().stop();
                        }
                    });
                } else if (!response.success && response.errorCode === 'Insufficient Price') {
                    otherredeemptionError.html('<span class="text-danger px-3 pt-1">Your DigiGold Amount Value is more than Cart Total Please Enter Less Amount</span>');
                    $.spinner().stop();
                } else {
                    $.spinner().stop();
                    otherredeemptionError.html('<span class="text-danger px-3 pt-1">Insufficient Balance</span>');
                }
            },
            error: function () {
                $.spinner().stop();
            }
        });
        return true;
    });

    $('body').on('click', '.proceed-digigold-sell-mobile', function (e) {
        $.spinner().start();
        e.preventDefault();
        var data = {};
        var errorInsufficientBalmobile = $('.insufficientBal').val();
        var apigoldrate = $('input[name="gold-rate"]').val();
        var digiGoldOtherRedeemption = Number($('.digiGoldOtherRedeemptionBalance').val());
        var sellableBalance = Number($('input[name="gold-balance"]').val());
        var redeemptionError = $('.redeemption-error');
        var otherGoldBalance = Number($('.digiGoldOtherRedeemptionBalance').val());
        var otherredeemptionError = $('.other-redeemption-error');
        data.digiGoldBalance = sellableBalance;
        var gramValue;
        if (sellableBalance > 0) {
            if ($('.digi-gold-sell-input-mobile').attr('data-type', 'digiGoldDiv')) {
                var digiGoldAmount = Number($('.digi-gold-sell-input-mobile').val());
                var inputData = $('.digi-gold-sell-input-mobile').val();
                var gramVal = (inputData / apigoldrate).toFixed(5);
                var actualVal = gramVal.toString();
                gramValue = Number(actualVal.substring(0, actualVal.length - 1));
                if (sellableBalance > gramValue) {
                    data.digiGoldAmount = digiGoldAmount;
                    data.gramValue = gramValue;
                } else {
                    $.spinner().stop();
                    redeemptionError.html(`<span class="text-danger px-3 pt-1">${errorInsufficientBalmobile}</span>`);
                    return false;
                }
            }
        }
        if (otherGoldBalance > 0) {
            if ($('.digi-gold-other-amount-mobile').attr('data-type', 'digiGoldOtherDiv')) {
                var digigoldval = Number($('.digi-gold-other-amount-mobile').val());
                var othergramVal = (digigoldval / apigoldrate).toFixed(5);
                var otheractualVal = othergramVal.toString();
                var othergramValue = Number(otheractualVal.substring(0, otheractualVal.length - 1));
                if (digiGoldOtherRedeemption > othergramValue) {
                    data.otherDigiGoldAmount = digigoldval;
                    data.otherDigiGoldGramValue = othergramValue;
                } else {
                    $.spinner().stop();
                    otherredeemptionError.html(`<span class="text-danger px-3 pt-1">${errorInsufficientBalmobile}</span>`);
                    return false;
                }
            }
        }
        $.ajax({
            url: $('.digiGoldSellRateURL').val(),
            method: 'post',
            data: {
                digiGoldCheckout: JSON.stringify(data)
            },
            success: function (response) {
                if (response.success) {
                    var digiGoldCheckoutObj = response.digiGoldCheckoutObj;
                    $.ajax({
                        url: $('.digiGoldCheckoutComponent').val(),
                        method: 'get',
                        data: {
                            digiGoldCheckoutObj: digiGoldCheckoutObj
                        },
                        success: function (resp) {
                            $('.digigold-checkout-redeemption').empty().html(resp);
                            $.spinner().stop();
                        }
                    });
                } else if (!response.success && response.errorCode === 'Insufficient Price') {
                    $('.other-redeemption-error').html('<span class="text-danger px-3 pt-1">Your DigiGold Amount Value is more than Cart Total Please Enter Less Amount</span>');
                    $.spinner().stop();
                } else {
                    $.spinner().stop();
                    $('.other-redeemption-error').html('<span class="text-danger px-3 pt-1">Insufficient Balance</span>');
                }
            },
            error: function () {
                $.spinner().stop();
            }
        });
        return true;
    });
});

$('body').on('click', '.verifyotp', function (e) {
    e.preventDefault();
    var mobileNumber = $('.mobile-number').val();
    var mobileErrorMsg = $('.mobile-num-error-message');
    var verifyObject;
    if (mobileNumber.length >= 10) {
        if (mobileNumber.length >= 14) {
            mobileErrorMsg.html('Please enter a valid mobile number');
            return false;
        }
        mobileErrorMsg.empty();
        var verifyOTP = $('.verifyOTP').val();
        $('body').spinner().start();
        $.ajax({
            url: verifyOTP,
            method: 'POST',
            data: {
                mobileNumber: mobileNumber,
                countryCode: '+91'
            },
            success: function (response) {
                if (response.validationError) {
                    $('body').spinner().stop();
                    mobileErrorMsg.html(`<span>${response.errorMsg}</span>`);
                } else {
                    verifyObject = {
                        offerType: 'digital gold redemption'
                    };
                    tagmanager.OTPVerify(verifyObject);
                    $('.CheckoutLoginStep').empty().html(response);
                    $('body').spinner().stop();
                }
            },
            error: function () {
                $('body').spinner().stop();
            }
        });
    } else {
        mobileErrorMsg.html('Please enter a valid mobile number');
    }
    return true;
});

$('body').on('click', '.optconfirmbtn', function (e) {
    var dataObject;
    var verifyObject;
    e.preventDefault();
    var redeemGramVal = Number($('.redeemGramValue').val());
    var confirmOTP = $('.confirmOTP').val();
    var number = $('.phoneNo').val();
    var optVal = $('.otp').val();
    var dataForRedeem = sessionStorage.getItem('dataForRedeem');
    if (Number(optVal) > 2) {
        $('body').spinner().start();
        $.ajax({
            url: confirmOTP,
            method: 'post',
            data: {
                otp: optVal,
                mobileNumber: number,
                digigoldtotalBal: redeemGramVal,
                redeemInfo: dataForRedeem
            },
            success: function (response) {
                if (response.success) {
                    sessionStorage.removeItem('dataForRedeem');
                    $('.digigold-payment').find('.payment-check-icon').removeClass('d-none');
                    if (window.sitePreferences.siteId === 'mia') {
                        $('.redeemedDigigoldAmount').html(response.digigoldDiscountSummary);
                        $('#DigigoldRedeemModal').modal('hide');
                        $('.digigold-redeem-apply-btn').removeClass('d-flex').addClass('d-none');
                        $('.payment-check-icon').addClass('d-flex');
                    }
                    dataObject = {
                        offerType: 'digital gold',
                        status: 'succesful'
                    };
                    verifyObject = {
                        offerType: 'digital gold redemption'
                    };
                    tagmanager.OTPVerify(verifyObject);
                    tagmanager.offerRedemptions(dataObject);
                    $('.sub-total-container').replaceWith(response.orderSummary);
                    checkoutPaymentSection.methods.updatePaymentMethods();
                    $('body').trigger('checkout:order-summary-updated');

                    $.ajax({
                        url: $('.digiGoldCheckoutComponent').val(),
                        method: 'GET',
                        success: function (digiGoldResponse) {
                            $('body').spinner().stop();
                            $('.digigold-checkout-redeemption').empty().html(digiGoldResponse);
                            var amount = $('.sub-total-container').find('#payableTotals').html();
                            $('.guest-footer-cart').find('.totalamount').html(amount);
                            $('.toast-success-container').removeClass('hide-success-toast');
                            $('.toast-success-message').html('Successfully Redeemed DigiGold Balance');
                            if (window.sitePreferences.siteId === 'mia') {
                                $('.toast-success.toast-green').addClass('d-none');
                            }
                        },
                        error: function () {
                            $('body').spinner().stop();
                        }
                    });
                } else {
                    dataObject = {
                        offerType: 'digital gold',
                        status: 'failed'
                    };
                    tagmanager.offerRedemptions(dataObject);
                    $('body').spinner().stop();
                    $('.otp-confirm-error').empty().html('<p class="text-danger">Invalid OTP</p>');
                    if (!response.disableotpfield) {
                        $('.enter-otp').addClass('is-customer-otp-limit-true');
                        $('.otp-limit').removeClass('d-none');
                        $('.otp-confirm-error').addClass('d-none');
                    }
                }
            }
        });
    } else {
        $('.otp-confirm-error').empty().html('<p class="text-danger">Please Enter OTP</p>');
    }
});

$('body').on('click', '.otpValidated', function (e) {
    e.preventDefault();
    var confirmOTP = $('.otpCOnfirmURL').val();
    var optVal = $('#myotp').val();
    var number = $('.customerNumber').val();
    var checkoutTableURL = $('.digiGoldRedeemptonMain').val();
    if (optVal.length > 2) {
        if (optVal.length > 9) {
            $('.otp-confirm-error').empty().html('<span class="text-danger">Please Enter Valid OTP</span>');
            return false;
        }
        $('body').spinner().start();
        $('.otp-confirm-error').empty();
        $.ajax({
            url: confirmOTP,
            method: 'post',
            data: {
                otp: optVal,
                mobileNumber: number
            },
            success: function (response) {
                if (response.success) {
                    $.ajax({
                        url: checkoutTableURL,
                        method: 'POST',
                        data: {
                            phoneNumber: response.phoneNumber
                        },
                        success: function (data) {
                            $('.digigold-checkout-redeemption').empty().html(data);
                            $('body').spinner().stop();
                        },
                        error: function () {
                            $('body').spinner().stop();
                        }
                    });
                } else {
                    $('.otp-confirm-error').empty().html('<span class="text-danger">Invalid OTP</span>');
                    $('body').spinner().stop();
                }
            },
            error: function () {
                $('body').spinner().stop();
            }
        });
    } else {
        $('.otp-confirm-error').empty().html('<span class="text-danger">Please Enter OTP</span>');
    }
    return true;
});

$('body').on('click', '.remove-digigold-discount', function () {
    var removeDiscountURL = $(this).data('url');
    var thisElement = $(this);
    $.ajax({
        url: removeDiscountURL,
        method: 'post',
        success: function (response) {
            if (!response.error) {
                $('.digigold-payment').find('.payment-check-icon').addClass('d-none');
                $('.sub-total-container').replaceWith(response.orderSummary);
                let componentKey = thisElement.data('event-id');
                let componentValue = thisElement.data('offer-type');
                let removeDiscountEvent = $('.payment-options').data('discount-remove');
                if (window.sitePreferences.siteId === 'mia') {
                    $('.redeemedDigigoldAmount').html('');
                    $('.digigold-redeem-apply-btn').addClass('d-flex justify-content-end align-items-center ml-auto').removeClass('d-none');
                    $('.payment-check-icon').removeClass('d-flex').addClass('d-none');
                }
                // here tagmanager code
                tagmanager.twoGTMDynamicComponent(removeDiscountEvent, componentKey, componentValue);
                checkoutPaymentSection.methods.updatePaymentMethods();
                var amount = $('.sub-total-container').find('#payableTotals').html();
                $('.guest-footer-cart').find('.totalamount').html(amount);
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
                $.ajax({
                    url: checkoutTableURL,
                    method: 'GET',
                    data: {
                        phoneNumber: number
                    },
                    success: function (data) {
                        digigoldcheckoutredeemption.empty().html(data);
                        $('body').spinner().stop();
                    },
                    error: function () {
                        $('body').spinner().stop();
                    }
                });
            }
        }
    });
});

window.addEventListener('load', function () {
    var dataCheckoutStage = $('#checkout-main').attr('data-checkout-stage');
    if (dataCheckoutStage === 'customer' || dataCheckoutStage === 'shipping') {
        var digiGoldSessionURL = $('.DigiDoldCheckoutSession').val();
        if (digiGoldSessionURL) {
            $.ajax({
                url: digiGoldSessionURL,
                method: 'GET',
                success: function () { }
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
    $('body').spinner().start();
    $('.other-redeemption-error').empty();
    $.ajax({
        url: resendOTPURL,
        method: 'POST',
        data: {
            phoneNo: phoneNo,
            sellableBalance: sellableBalance
        },
        success: function (response) {
            if (response.success) {
                $('body').spinner().stop();
                otpConfirmError.empty().html('<p class="text-danger">OTP Sent Successfully</p>');
            } else {
                $('body').spinner().stop();
            }
        }
    });
});

$('body').on('click', '.resend-otp-btn', function (e) {
    e.preventDefault();
    $('body').spinner().start();
    var otpsentURL = $('.tanishqOTPURL').val();
    var customerNumber = $('.customerNumber').val();
    $.ajax({
        url: otpsentURL,
        method: 'POST',
        data: {
            mobileNumber: customerNumber,
            countryCode: '+91'
        },
        success: function (response) {
            if (response.success) {
                $('body').spinner().stop();
                $('.otp-confirm-error').empty().html('<span class="text-danger">OTP Sent Successfully</span>');
            } else {
                $('body').spinner().stop();
                $('.otp-confirm-error').empty().html('<span class="text-danger">Please try again</span>');
            }
        }
    });
});

$('body').on('input', '.digigold-mobile-otp, .digigold-otp', function () {
    var maxLength = $(this).attr('maxlength');
    var data = $(this).val();
    if ((data.length > maxLength) || !(/^\d+$/.test(data))) {
        $(this).val(data.slice(0, -1));
    }
});
