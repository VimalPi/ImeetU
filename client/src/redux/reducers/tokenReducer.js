import { SET_TOKEN, CLEAR_TOKEN, REFRESH_TOKEN } from '../actions/tokenActions';

const initialState = {
  accessToken: null,
  refreshToken: null,
  isAuthenticated: false,
  tokenExpiry: null,
  loading: false,
  error: null,
};

const tokenReducer = (state = initialState, action) => {
  switch (action.type) {
    case SET_TOKEN:
      return {
        ...state,
        accessToken: action.payload.accessToken,
        refreshToken: action.payload.refreshToken,
        isAuthenticated: true,
        tokenExpiry: action.payload.tokenExpiry,
        loading: false,
        error: null,
      };

    case REFRESH_TOKEN:
      return {
        ...state,
        accessToken: action.payload.accessToken,
        tokenExpiry: action.payload.tokenExpiry,
        loading: false,
        error: null,
      };

    case CLEAR_TOKEN:
      return {
        ...state,
        accessToken: null,
        refreshToken: null,
        isAuthenticated: false,
        tokenExpiry: null,
        error: null,
      };

    default:
      return state;
  }
};

export default tokenReducer;
