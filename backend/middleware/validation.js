const { body, param, query } = require('express-validator');

// Registration validation
const validateRegistration = [
    body('nic')
        .notEmpty().withMessage('NIC is required')
        .matches(/^([0-9]{9}[vVxX]|[0-9]{12})$/).withMessage('Invalid NIC format'),
    body('email')
        .notEmpty().withMessage('Email is required')
        .isEmail().withMessage('Invalid email format'),
    body('password')
        .notEmpty().withMessage('Password is required')
        .isLength({ min: 6 }).withMessage('Password must be at least 6 characters'),
    body('full_name')
        .notEmpty().withMessage('Full name is required')
        .isLength({ min: 2 }).withMessage('Name must be at least 2 characters'),
    body('phone_number')
        .optional()
        .matches(/^[0-9]{10}$/).withMessage('Invalid phone number format'),
    body('date_of_birth')
        .optional()
        .isISO8601().withMessage('Invalid date format'),
    body('gender')
        .optional()
        .isIn(['Male', 'Female', 'Other']).withMessage('Invalid gender')
];

// Login validation
const validateLogin = [
    body('username')
        .notEmpty().withMessage('Username is required'),
    body('password')
        .notEmpty().withMessage('Password is required')
];

// Forgot password validation
const validateForgotPassword = [
    body('email')
        .notEmpty().withMessage('Email is required')
        .isEmail().withMessage('Invalid email format')
];

// Reset password validation
const validateResetPassword = [
    body('token')
        .notEmpty().withMessage('Reset token is required'),
    body('newPassword')
        .notEmpty().withMessage('New password is required')
        .isLength({ min: 6 }).withMessage('Password must be at least 6 characters')
];

// Scheme application validation
const validateSchemeApplication = [
    body('documents')
        .optional()
        .isArray().withMessage('Documents must be an array'),
    body('remarks')
        .optional()
        .isLength({ max: 500 }).withMessage('Remarks cannot exceed 500 characters')
];

module.exports = {
    validateRegistration,
    validateLogin,
    validateForgotPassword,
    validateResetPassword,
    validateSchemeApplication
};