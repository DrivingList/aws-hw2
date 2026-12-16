// Fill these in after creating the AWS resources.
window.APP_CONFIG = {
  region: "us-east-1",

  // S3 bucket name (Step 1)
  bucket: "YOUR-BUCKET-NAME",

  // Cognito domain, e.g. "https://us-east-1abcd1234.auth.us-east-1.amazoncognito.com" (Step 3)
  cognitoDomain: "https://YOUR-COGNITO-DOMAIN",

  // Cognito app client ID (Step 3)
  clientId: "YOUR-APP-CLIENT-ID",

  // Where Cognito sends the user back after login/logout.
  // Must exactly match a callback / sign-out URL configured in the Cognito app client.
  redirectUri: window.location.origin + "/",
};
